"""
System job schedules must survive the loss of their queue entry.

NetBox keeps a `core.Job` row in an enqueued state and schedules nothing more
at worker start, without a check that the RQ entry behind the row exists. These
tests pin the plugin guard that retires such a row and lets NetBox create a new
schedule.
"""

import uuid
from datetime import timedelta
from unittest import mock

from core.choices import JobStatusChoices
from core.models import Job
from django.test import TestCase
from django.utils import timezone
from netbox.registry import registry
from redis.exceptions import ConnectionError as RedisConnectionError
from rq.job import JobStatus

from netbox_openbao import jobs
from netbox_openbao.jobs import (
    ORPHANED_SCHEDULE_ERROR,
    CredentialVerifyJob,
    SelfHealingScheduleMixin,
)

INTERVAL = 1440


class _Entry:
    def __init__(self, status):
        self.status = status

    def get_status(self, refresh=True):
        return self.status


class _Queue:
    """A queue that answers `fetch_job` from a fixed mapping."""

    def __init__(self, entries=None, error=None):
        self.entries = entries or {}
        self.error = error
        self.fetched = []

    def fetch_job(self, job_id):
        self.fetched.append(job_id)
        if self.error is not None:
            raise self.error
        return self.entries.get(job_id)


class SelfHealingScheduleTest(TestCase):

    def _row(self, status=JobStatusChoices.STATUS_SCHEDULED, **kwargs):
        defaults = {
            'name': CredentialVerifyJob.name,
            'status': status,
            'interval': INTERVAL,
            'scheduled': timezone.now() - timedelta(days=60),
            'job_id': uuid.uuid4(),
            'queue_name': 'default',
        }
        defaults.update(kwargs)
        return Job.objects.create(**defaults)

    def _enqueue_once(self, queue):
        """Run the worker-start call with the queue and the new enqueue stubbed."""
        with (
            mock.patch.object(jobs.django_rq, 'get_queue', return_value=queue) as get_queue,
            mock.patch('netbox.jobs.Job.enqueue', return_value=mock.sentinel.new_job) as enqueue,
        ):
            result = CredentialVerifyJob.enqueue_once(interval=INTERVAL)
        return result, enqueue, get_queue

    def test_row_without_queue_entry_is_retired_and_rescheduled(self):
        orphan = self._row()

        with self.assertLogs('netbox.plugins.netbox_openbao', level='ERROR') as logs:
            result, enqueue, get_queue = self._enqueue_once(_Queue())

        orphan.refresh_from_db()
        self.assertEqual(orphan.status, JobStatusChoices.STATUS_FAILED)
        self.assertEqual(orphan.error, ORPHANED_SCHEDULE_ERROR)
        self.assertIsNotNone(orphan.completed)
        self.assertIs(result, mock.sentinel.new_job)
        enqueue.assert_called_once()
        self.assertEqual(enqueue.call_args.kwargs['interval'], INTERVAL)
        self.assertEqual(enqueue.call_args.kwargs['name'], CredentialVerifyJob.name)
        get_queue.assert_called_with('default')
        self.assertIn(f'job #{orphan.pk}', logs.output[0])

    def test_row_with_dead_queue_entry_is_retired(self):
        for state in (JobStatus.FAILED, JobStatus.FINISHED, JobStatus.STOPPED, JobStatus.CANCELED):
            with self.subTest(state=state):
                orphan = self._row()
                queue = _Queue({str(orphan.job_id): _Entry(state)})

                with self.assertLogs('netbox.plugins.netbox_openbao', level='ERROR'):
                    _, enqueue, _ = self._enqueue_once(queue)

                orphan.refresh_from_db()
                self.assertEqual(orphan.status, JobStatusChoices.STATUS_FAILED)
                enqueue.assert_called_once()

    def test_running_row_without_queue_entry_is_retired(self):
        # A worker that is killed during a run leaves the row `running`.
        orphan = self._row(status=JobStatusChoices.STATUS_RUNNING, started=timezone.now())

        with self.assertLogs('netbox.plugins.netbox_openbao', level='ERROR'):
            _, enqueue, _ = self._enqueue_once(_Queue())

        orphan.refresh_from_db()
        self.assertEqual(orphan.status, JobStatusChoices.STATUS_FAILED)
        enqueue.assert_called_once()

    def test_live_schedule_is_kept(self):
        for row_status, entry_state in (
            (JobStatusChoices.STATUS_SCHEDULED, JobStatus.SCHEDULED),
            (JobStatusChoices.STATUS_PENDING, JobStatus.QUEUED),
            # The job runs in a second worker at this moment.
            (JobStatusChoices.STATUS_RUNNING, JobStatus.STARTED),
        ):
            with self.subTest(row_status=row_status):
                Job.objects.all().delete()
                live = self._row(status=row_status)
                queue = _Queue({str(live.job_id): _Entry(entry_state)})

                with self.assertNoLogs('netbox.plugins.netbox_openbao', level='WARNING'):
                    result, enqueue, _ = self._enqueue_once(queue)

                live.refresh_from_db()
                self.assertEqual(live.status, row_status)
                self.assertEqual(live.error, '')
                self.assertEqual(result.pk, live.pk)
                enqueue.assert_not_called()

    def test_queue_read_error_keeps_the_row(self):
        row = self._row()
        queue = _Queue(error=RedisConnectionError('connection refused'))

        with self.assertLogs('netbox.plugins.netbox_openbao', level='WARNING') as logs:
            result, enqueue, _ = self._enqueue_once(queue)

        row.refresh_from_db()
        self.assertEqual(row.status, JobStatusChoices.STATUS_SCHEDULED)
        self.assertEqual(result.pk, row.pk)
        enqueue.assert_not_called()
        self.assertIn('Could not check the queue entry', logs.output[0])

    def test_terminal_rows_and_other_jobs_are_not_touched(self):
        finished = self._row(status=JobStatusChoices.STATUS_COMPLETED)
        foreign = self._row(name='System Housekeeping')
        queue = _Queue()

        _, enqueue, _ = self._enqueue_once(queue)

        finished.refresh_from_db()
        foreign.refresh_from_db()
        self.assertEqual(finished.status, JobStatusChoices.STATUS_COMPLETED)
        self.assertEqual(foreign.status, JobStatusChoices.STATUS_SCHEDULED)
        self.assertEqual(queue.fetched, [])
        enqueue.assert_called_once()

    def test_row_without_queue_name_uses_the_default_queue(self):
        orphan = self._row(queue_name='')

        with self.assertLogs('netbox.plugins.netbox_openbao', level='ERROR'):
            _, _, get_queue = self._enqueue_once(_Queue())

        get_queue.assert_called_with('default')
        orphan.refresh_from_db()
        self.assertEqual(orphan.status, JobStatusChoices.STATUS_FAILED)


class SystemJobRegistrationTest(TestCase):

    def test_every_openbao_system_job_heals_its_schedule(self):
        registered = [
            job for job in registry['system_jobs']
            if job.__module__ == 'netbox_openbao.jobs'
        ]

        self.assertEqual(
            sorted(job.__name__ for job in registered),
            [
                'AccessLogPruneJob',
                'CredentialVerifyJob',
                'EngineHealthJob',
                'ExpiryScanJob',
                'RotationDueJob',
            ],
        )
        for job in registered:
            with self.subTest(job=job.__name__):
                self.assertTrue(issubclass(job, SelfHealingScheduleMixin))
                # The mixin must come first, or NetBox's method wins the lookup.
                self.assertIs(
                    job.enqueue_once.__func__,
                    SelfHealingScheduleMixin.enqueue_once.__func__,
                )
