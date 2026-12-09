"""
UI views.

The reveal view is **POST-only**. A GET-reachable reveal URL can be
bookmarked, prefetched by the browser, followed by a link scanner, or replayed
from history — all of which would fetch a secret without anyone deciding to.
Requiring a POST means a reveal is always a deliberate act, and it keeps the
credential out of the URL bar and the referrer header.
"""

import math
import time
from datetime import timedelta

from dcim.models import Device
from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin
from django.core.exceptions import PermissionDenied
from django.core.exceptions import PermissionDenied as DjangoPermissionDenied
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import DatabaseError
from django.db.models import Count
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.translation import gettext_lazy as _
from django.views.generic import View
from extras.ui.panels import CustomFieldsPanel, TagsPanel
from netbox.object_actions import AddObject
from netbox.ui import layout
from netbox.ui.panels import CommentsPanel
from netbox.views import generic
from utilities.views import ContentTypePermissionRequiredMixin, ObjectPermissionRequiredMixin, register_model_view

from . import filtersets, forms, tables
from .administration import get_administration_backend, record_capability_observation
from .administration.audit import AdministrationAuditError, log_administration
from .administration.cluster import collect_cluster_state
from .api.throttling import RevealRateThrottle
from .backends.exceptions import BackendConfigurationError, OpenBaoAuthError, OpenBaoError
from .choices import AccessActionChoices, AuthMethodChoices, BackendChoices, CredentialStatusChoices
from .conf import assignable_model_labels
from .material_transactions import material_transaction
from .models import (
    Credential,
    CredentialAccessLog,
    CredentialAssignment,
    CredentialPolicy,
    CredentialTypeSchema,
    EngineAuthMaterial,
    OpenBaoAdministrationLog,
    OpenBaoCluster,
    OpenBaoProcedureRun,
    OpenBaoSettings,
    SecretEngine,
    SSHPublicKey,
)
from .models.auth import AUTH_MATERIAL_FIELDS
from .models.settings import STATIC_INTERVAL_SETTINGS
from .quickadd import quick_add_ssh
from .rpc import dispatch_openbao_procedure
from .services import discard_staged, log_access, promote_staged, reveal_material
from .ui import panels as openbao_panels

__all__ = (
    'CredentialAccessLogListView',
    'CredentialAccessLogView',
    'CredentialAssignmentDeleteView',
    'CredentialAssignmentEditView',
    'CredentialAssignmentListView',
    'CredentialAssignmentView',
    'CredentialBulkDeleteView',
    'CredentialDeleteView',
    'CredentialEditView',
    'CredentialListView',
    'CredentialPolicyDeleteView',
    'CredentialPolicyEditView',
    'CredentialPolicyListView',
    'CredentialPolicyView',
    'CredentialDiscardView',
    'CredentialPromoteView',
    'CredentialRevealPartialView',
    'QuickAddSSHView',
    'CredentialTypeSchemaDeleteView',
    'CredentialTypeSchemaEditView',
    'CredentialTypeSchemaListView',
    'CredentialTypeSchemaView',
    'EngineAuthMaterialEditView',
    'EngineAuthMaterialListView',
    'CredentialRevealView',
    'CredentialView',
    'OpenBaoProcedureRunListView',
    'OpenBaoProcedureRunView',
    'OpenBaoAdministrationLogListView',
    'OpenBaoAdministrationLogView',
    'OpenBaoClusterBulkDeleteView',
    'OpenBaoClusterAdministrationView',
    'OpenBaoOverviewClusterCardView',
    'OpenBaoOverviewView',
    'OpenBaoClusterAuthenticationView',
    'OpenBaoClusterAccessView',
    'OpenBaoClusterOperationsView',
    'OpenBaoClusterSecretEnginesView',
    'OpenBaoClusterCapabilitiesView',
    'OpenBaoClusterDeleteView',
    'OpenBaoClusterEditView',
    'OpenBaoClusterListView',
    'OpenBaoClusterView',
    'SecretEngineBulkDeleteView',
    'SecretEngineDeleteView',
    'SecretEngineEditView',
    'SecretEngineListView',
    'SecretEngineRunProcedureView',
    'SecretEngineView',
)


class _SafeAuthMaterialExportRows(list):
    """List-like export context retaining only the model name for filenames."""

    model = EngineAuthMaterial


@register_model_view(EngineAuthMaterial, 'list', path='', detail=False)
class EngineAuthMaterialListView(generic.ObjectListView):
    queryset = EngineAuthMaterial.objects.select_related('engine', 'policy', 'cluster')
    table = tables.EngineAuthMaterialTable
    actions = (AddObject,)

    def export_template(self, template, request):
        """Render custom exports from status dictionaries, never raw ciphertext rows."""
        safe_rows = _SafeAuthMaterialExportRows(
            instance.serialize_object() for instance in self.queryset
        )
        return template.render_to_response(queryset=safe_rows)


@register_model_view(EngineAuthMaterial, 'add', detail=False)
@register_model_view(EngineAuthMaterial, 'edit')
class EngineAuthMaterialEditView(generic.ObjectEditView):
    queryset = EngineAuthMaterial.objects.select_related('engine', 'policy', 'cluster')
    form = forms.EngineAuthMaterialForm


@register_model_view(EngineAuthMaterial, 'delete')
class EngineAuthMaterialDeleteView(generic.ObjectDeleteView):
    queryset = EngineAuthMaterial.objects.select_related('engine', 'policy', 'cluster')


def _never_store(response):
    response['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
    response['Pragma'] = 'no-cache'
    response['Expires'] = '0'
    return response


def _overview_summary(user):
    clusters = list(OpenBaoCluster.objects.restrict(user, 'view'))
    visible_cluster_ids = {cluster.pk for cluster in clusters}
    engines = list(
        SecretEngine.objects.restrict(user, 'view').select_related('cluster')
    )
    for engine in engines:
        if engine.cluster_id is None:
            engine.overview_cluster = None
            engine.overview_cluster_label = _('Legacy engine')
        elif engine.cluster_id in visible_cluster_ids:
            engine.overview_cluster = engine.cluster
            engine.overview_cluster_label = engine.cluster.name
        else:
            engine.overview_cluster = None
            engine.overview_cluster_label = _('Restricted cluster')
    credentials = Credential.objects.restrict(user, 'view')
    counts = dict(credentials.values_list('status').annotate(total=Count('pk')))
    credential_counts = [
        {
            'value': value,
            'label': label,
            'color': CredentialStatusChoices.colors.get(value),
            'count': counts.get(value, 0),
        }
        for value, label in CredentialStatusChoices
    ]
    access_logs = CredentialAccessLog.objects.restrict(user, 'view').filter(
        timestamp__gte=timezone.now() - timedelta(hours=24)
    )
    return {
        'clusters': clusters,
        'engines': engines,
        'credential_counts': credential_counts,
        'staged_credential_count': credentials.filter(staged_kv_version__isnull=False).count(),
        'access_log_count': access_logs.count(),
        'access_log_failure_count': access_logs.filter(success=False).count(),
        'discoverable_cluster_ids': set(
            OpenBaoCluster.objects.restrict(user, 'discover').values_list('pk', flat=True)
        ),
    }


class OpenBaoOverviewView(LoginRequiredMixin, View):
    """Render database-only inventory before live cards load independently."""

    def get(self, request):
        response = render(request, 'netbox_openbao/overview.html', _overview_summary(request.user))
        return _never_store(response)


OVERVIEW_TIMEOUT = 5
OVERVIEW_DEADLINE = 12


class _OverviewBudget:
    def __init__(self):
        self.ends_at = time.monotonic() + OVERVIEW_DEADLINE
        self.exhausted = False

    def remaining(self) -> float:
        """Seconds left in the card budget; every later read is capped by it."""
        left = self.ends_at - time.monotonic()
        self.exhausted = left <= 0
        return max(left, 0.0)

    def timeout(self) -> float:
        """Per-read timeout: the transport timeout, capped by the remaining budget."""
        return min(OVERVIEW_TIMEOUT, self.remaining())


def _overview_node_role(state) -> str:
    """Derive the node role from reviewed state rather than a second health probe."""
    seal, leader = state['seal'], state['leader']
    if not seal.initialized:
        return _('Not initialized')
    if seal.sealed:
        return _('Sealed')
    if leader is None:
        return _('Unknown')
    if leader.ha_enabled and not leader.is_self:
        return _('Standby')
    return _('Active')


def _overview_state(backend, budget):
    """
    Read the seal state, then the optional leader, HA, and Raft details.

    The seal state is the headline of the card, so a policy that refuses the
    authenticated detail reads must not hide it. Only the detail section
    degrades; an unreadable seal state still fails the whole card.
    """
    seal = backend.seal_status(timeout=OVERVIEW_TIMEOUT)
    try:
        state = collect_cluster_state(
            backend, timeout=OVERVIEW_TIMEOUT, seal=seal, budget=budget.remaining
        )
        if budget.exhausted:
            return state, _('Leader, HA, and Raft details are unavailable.'), 'skipped'
        status = 'skipped' if seal.sealed or not seal.initialized else 'ok'
        return state, None, status
    except OpenBaoAuthError:
        message = _("The cluster service identity's policy does not grant the leader, HA, or Raft status reads.")
        status = 'policy-denied'
    except BackendConfigurationError:
        # The authenticated reads never ran, for example because the engine
        # has no stored service identity. The seal headline was read without
        # authentication and stays visible; only the details degrade.
        message = _('Authenticated cluster details are not configured.')
        status = 'not-configured'
    except OpenBaoError:
        message = _('Leader, HA, and Raft details are unavailable.')
        status = 'unavailable'
    return {'seal': seal, 'leader': None, 'ha': None, 'raft': None}, message, status


def _overview_metrics(backend, state, budget):
    if state['seal'].sealed:
        return None, None, 'skipped'
    timeout = budget.timeout()
    if budget.exhausted:
        return None, _('Metrics are unavailable.'), 'skipped'
    try:
        return backend.metrics(timeout=timeout), None, 'ok'
    except OpenBaoAuthError:
        return None, _("The cluster service identity's policy does not grant read on sys/metrics."), 'policy-denied'
    except BackendConfigurationError:
        if backend.cluster.backend == BackendChoices.BACKEND_BROKER:
            return None, _('Metrics are not available through the broker.'), 'unsupported'
        return None, _('Authenticated metrics are not configured.'), 'not-configured'
    except OpenBaoError:
        return None, _('Metrics are unavailable.'), 'unavailable'
    except Exception:
        return None, _('Metrics are unavailable.'), 'unavailable'


def _overview_audit_message(details_status, metrics_status):
    return (
        'Rendered the OpenBao overview cluster card '
        f'(details: {details_status}; metrics: {metrics_status})'
    )


class OpenBaoOverviewClusterCardView(ObjectPermissionRequiredMixin, View):
    queryset = OpenBaoCluster.objects.all()
    http_method_names = ('get', 'head', 'options')

    def get_required_permission(self):
        return 'netbox_openbao.discover_openbaocluster'

    def get(self, request, pk):
        cluster = get_object_or_404(self.queryset.restrict(request.user, 'discover'), pk=pk)
        context = {'object': cluster, 'error': None}
        try:
            budget = _OverviewBudget()
            backend = get_administration_backend(cluster, timeout=OVERVIEW_TIMEOUT)
            context['state'], context['details_error'], details_status = _overview_state(backend, budget)
            context['node_role'] = _overview_node_role(context['state'])
            leader = context['state']['leader']
            raft = context['state']['raft']
            context['raft_lag'] = (
                max(leader.raft_committed_index - leader.raft_applied_index, 0) if leader else None
            )
            context['raft_voter_count'] = sum(peer.voter for peer in raft.peers) if raft else 0
            context['metrics'], context['metrics_error'], metrics_status = _overview_metrics(
                backend, context['state'], budget
            )
            log_administration(
                cluster,
                request.user,
                action='overview-ui',
                operation_id='cluster-overview',
                risk_level='read',
                success=True,
                status_code=200,
                message=_overview_audit_message(details_status, metrics_status),
                request=request,
            )
        except AdministrationAuditError:
            context = {'object': cluster, 'error': _('OpenBao is unavailable.')}
        except (DatabaseError, OpenBaoError):
            context = {'object': cluster, 'error': _('OpenBao is unavailable.')}
            try:
                log_administration(
                    cluster,
                    request.user,
                    action='overview-ui',
                    operation_id='cluster-overview',
                    risk_level='read',
                    success=False,
                    status_code=503,
                    message='The OpenBao overview cluster card was unavailable.',
                    request=request,
                )
            except AdministrationAuditError:
                pass
        response = render(request, 'netbox_openbao/inc/overview_cluster_card.html', context)
        return _never_store(response)


#
# OpenBao clusters and capability discovery
#

@register_model_view(OpenBaoCluster, 'list', path='', detail=False)
class OpenBaoClusterListView(generic.ObjectListView):
    queryset = OpenBaoCluster.objects.annotate(mount_count=Count('secret_engines'))
    table = tables.OpenBaoClusterTable
    filterset = filtersets.OpenBaoClusterFilterSet
    filterset_form = forms.OpenBaoClusterFilterForm


@register_model_view(OpenBaoCluster)
class OpenBaoClusterView(generic.ObjectView):
    queryset = OpenBaoCluster.objects.all()
    layout = layout.SimpleLayout(
        left_panels=[
            openbao_panels.OpenBaoClusterPanel(),
            CustomFieldsPanel(),
            TagsPanel(),
        ],
        right_panels=[
            openbao_panels.OpenBaoClusterStatusPanel(),
            CommentsPanel(),
        ],
    )


@register_model_view(OpenBaoCluster, 'capabilities')
class OpenBaoClusterCapabilitiesView(ObjectPermissionRequiredMixin, View):
    queryset = OpenBaoCluster.objects.all()
    template_name = 'netbox_openbao/openbaocluster_capabilities.html'

    def get_required_permission(self):
        return 'netbox_openbao.discover_openbaocluster'

    def get(self, request, pk):
        cluster = get_object_or_404(self.queryset.restrict(request.user, 'discover'), pk=pk)
        document = None
        error = None
        try:
            document = get_administration_backend(cluster).discover_capabilities()
            record_capability_observation(cluster, request.user, document, request)
        except (AdministrationAuditError, DatabaseError, OpenBaoError):
            error = _('OpenBao administration is unavailable.')
            try:
                log_administration(
                    cluster,
                    request.user,
                    action='discover-capabilities',
                    risk_level='read',
                    success=False,
                    status_code=503,
                    message=str(error),
                    request=request,
                )
            except AdministrationAuditError:
                pass
        response = render(request, self.template_name, {
            'object': cluster,
            'document': document,
            'error': error,
            'return_url': cluster.get_absolute_url(),
        }, status=503 if error else 200)
        return _never_store(response)


@register_model_view(OpenBaoCluster, 'administration')
class OpenBaoClusterAdministrationView(ObjectPermissionRequiredMixin, View):
    """Render current lifecycle state and guarded REST action controls."""

    queryset = OpenBaoCluster.objects.all()
    template_name = 'netbox_openbao/openbaocluster_administration.html'

    def get_required_permission(self):
        return 'netbox_openbao.discover_openbaocluster'

    def get(self, request, pk):
        cluster = get_object_or_404(self.queryset.restrict(request.user, 'discover'), pk=pk)
        state = None
        error = None
        try:
            backend = get_administration_backend(cluster)
            state = collect_cluster_state(backend)
            log_administration(
                cluster,
                request.user,
                action='cluster-administration-ui',
                operation_id='cluster-state',
                risk_level='read',
                success=True,
                status_code=200,
                message='Rendered guarded cluster administration state.',
                request=request,
            )
        except (AdministrationAuditError, DatabaseError, OpenBaoError):
            error = _('OpenBao administration is unavailable.')
        response = render(request, self.template_name, {
            'object': cluster,
            'state': state,
            'error': error,
            'snapshot_limit': 512 * 1024 * 1024,
            'api_urls': {
                'initialize': reverse('plugins-api:netbox_openbao-api:openbaocluster-initialize', args=[cluster.pk]),
                'join': reverse('plugins-api:netbox_openbao-api:openbaocluster-join-raft', args=[cluster.pk]),
                'unseal': reverse('plugins-api:netbox_openbao-api:openbaocluster-unseal', args=[cluster.pk]),
                'seal': reverse('plugins-api:netbox_openbao-api:openbaocluster-seal', args=[cluster.pk]),
                'remove_peer': reverse(
                    'plugins-api:netbox_openbao-api:openbaocluster-remove-raft-peer', args=[cluster.pk]
                ),
                'snapshot': reverse(
                    'plugins-api:netbox_openbao-api:openbaocluster-raft-snapshot', args=[cluster.pk]
                ),
                'restore': reverse(
                    'plugins-api:netbox_openbao-api:openbaocluster-raft-snapshot-restore', args=[cluster.pk]
                ),
                'force_restore': reverse(
                    'plugins-api:netbox_openbao-api:openbaocluster-raft-snapshot-restore-force', args=[cluster.pk]
                ),
            },
            'return_url': cluster.get_absolute_url(),
        }, status=503 if error else 200)
        return _never_store(response)


@register_model_view(OpenBaoCluster, 'authentication')
class OpenBaoClusterAuthenticationView(ObjectPermissionRequiredMixin, View):
    """Render the request-scoped authentication and MFA workspace."""

    queryset = OpenBaoCluster.objects.all()
    template_name = 'netbox_openbao/openbaocluster_authentication.html'

    def get_required_permission(self):
        return 'netbox_openbao.view_authentication_openbaocluster'

    def get(self, request, pk):
        cluster = get_object_or_404(self.queryset.restrict(request.user, 'view_authentication'), pk=pk)
        try:
            log_administration(
                cluster,
                request.user,
                action='authentication-administration-ui',
                operation_id='authentication-workspace',
                risk_level='read',
                success=True,
                status_code=200,
                message='Rendered the request-scoped authentication administration workspace.',
                request=request,
            )
        except AdministrationAuditError:
            raise PermissionDenied(_('OpenBao administration access could not be audited.')) from None
        response = render(request, self.template_name, {
            'object': cluster,
            'api_base': reverse(
                'plugins-api:netbox_openbao-api:openbaocluster-detail',
                args=[cluster.pk],
            ),
            'return_url': cluster.get_absolute_url(),
        })
        return _never_store(response)


@register_model_view(OpenBaoCluster, 'access')
class OpenBaoClusterAccessView(ObjectPermissionRequiredMixin, View):
    """Render the request-scoped policy, identity, OIDC, and namespace workspace."""

    queryset = OpenBaoCluster.objects.all()
    template_name = 'netbox_openbao/openbaocluster_access.html'

    def get_required_permission(self):
        return 'netbox_openbao.view_access_openbaocluster'

    def get(self, request, pk):
        cluster = get_object_or_404(self.queryset.restrict(request.user, 'view_access'), pk=pk)
        try:
            log_administration(
                cluster,
                request.user,
                action='access-administration-ui',
                operation_id='access-workspace',
                risk_level='read',
                success=True,
                status_code=200,
                message='Rendered the request-scoped access administration workspace.',
                request=request,
            )
        except (AdministrationAuditError, DatabaseError):
            raise PermissionDenied(_('OpenBao administration audit is unavailable.')) from None
        response = render(request, self.template_name, {
            'object': cluster,
            'api_base': reverse(
                'plugins-api:netbox_openbao-api:openbaocluster-access-resources', args=[cluster.pk]
            ).removesuffix('access-resources/'),
            'return_url': cluster.get_absolute_url(),
        })
        return _never_store(response)


@register_model_view(OpenBaoCluster, 'operations')
class OpenBaoClusterOperationsView(ObjectPermissionRequiredMixin, View):
    """Render request-scoped leases, tools, and UI configuration."""

    queryset = OpenBaoCluster.objects.all()
    template_name = 'netbox_openbao/openbaocluster_operations.html'

    def get_required_permission(self):
        return 'netbox_openbao.view_operations_openbaocluster'

    def get(self, request, pk):
        cluster = get_object_or_404(self.queryset.restrict(request.user, 'view_operations'), pk=pk)
        try:
            log_administration(
                cluster,
                request.user,
                action='finalization-administration-ui',
                operation_id='finalization-workspace',
                risk_level='read',
                success=True,
                status_code=200,
                message='Rendered the request-scoped leases, tools, and UI configuration workspace.',
                request=request,
            )
        except (AdministrationAuditError, DatabaseError):
            raise PermissionDenied(_('OpenBao administration audit is unavailable.')) from None
        response = render(request, self.template_name, {
            'object': cluster,
            'api_base': reverse('plugins-api:netbox_openbao-api:openbaocluster-detail', args=[cluster.pk]),
            'return_url': cluster.get_absolute_url(),
        })
        return _never_store(response)


@register_model_view(OpenBaoCluster, 'secret_engines')
class OpenBaoClusterSecretEnginesView(ObjectPermissionRequiredMixin, View):
    """Render the secrets-engine lifecycle and classified explorer workspace."""

    queryset = OpenBaoCluster.objects.all()
    template_name = 'netbox_openbao/openbaocluster_secret_engines.html'

    def get_required_permission(self):
        return 'netbox_openbao.view_secret_engines_openbaocluster'

    def get(self, request, pk):
        cluster = get_object_or_404(self.queryset.restrict(request.user, 'view_secret_engines'), pk=pk)
        try:
            log_administration(
                cluster,
                request.user,
                action='secret-engine-administration-ui',
                operation_id='secret-engine-workspace',
                risk_level='read',
                success=True,
                status_code=200,
                message='Rendered the secrets-engine administration workspace.',
                request=request,
            )
        except AdministrationAuditError:
            raise PermissionDenied(_('OpenBao administration access could not be audited.')) from None
        response = render(request, self.template_name, {
            'object': cluster,
            'api_base': reverse('plugins-api:netbox_openbao-api:openbaocluster-detail', args=[cluster.pk]),
            'return_url': cluster.get_absolute_url(),
        })
        return _never_store(response)


@register_model_view(OpenBaoCluster, 'add', detail=False)
@register_model_view(OpenBaoCluster, 'edit')
class OpenBaoClusterEditView(generic.ObjectEditView):
    queryset = OpenBaoCluster.objects.all()
    form = forms.OpenBaoClusterForm


@register_model_view(OpenBaoCluster, 'delete')
class OpenBaoClusterDeleteView(generic.ObjectDeleteView):
    queryset = OpenBaoCluster.objects.all()


@register_model_view(OpenBaoCluster, 'bulk_delete', path='delete', detail=False)
class OpenBaoClusterBulkDeleteView(generic.BulkDeleteView):
    queryset = OpenBaoCluster.objects.all()
    filterset = filtersets.OpenBaoClusterFilterSet
    table = tables.OpenBaoClusterTable


#
# Secret engines
#

@register_model_view(SecretEngine, 'list', path='', detail=False)
class SecretEngineListView(generic.ObjectListView):
    queryset = SecretEngine.objects.annotate(credential_count=Count('credentials'))
    table = tables.SecretEngineTable
    filterset = filtersets.SecretEngineFilterSet
    filterset_form = forms.SecretEngineFilterForm


@register_model_view(SecretEngine)
class SecretEngineView(generic.ObjectView):
    queryset = SecretEngine.objects.all()
    layout = layout.SimpleLayout(
        left_panels=[
            openbao_panels.SecretEnginePanel(),
            CustomFieldsPanel(),
            TagsPanel(),
        ],
        right_panels=[
            openbao_panels.SecretEngineStatusPanel(),
            CommentsPanel(),
        ],
        bottom_panels=[
            openbao_panels.EnginePolicyPanel(),
            openbao_panels.EngineProcedureRunPanel(),
        ],
    )


@register_model_view(SecretEngine, 'bulk_delete', path='delete', detail=False)
class SecretEngineBulkDeleteView(generic.BulkDeleteView):
    queryset = SecretEngine.objects.all()
    filterset = filtersets.SecretEngineFilterSet
    table = tables.SecretEngineTable


@register_model_view(SecretEngine, 'run-procedure')
class SecretEngineRunProcedureView(ObjectPermissionRequiredMixin, View):
    queryset = SecretEngine.objects.all()
    template_name = 'netbox_openbao/secretengine_run_procedure.html'

    def get_required_permission(self):
        return 'netbox_openbao.change_secretengine'

    def get(self, request, pk):
        engine = get_object_or_404(self.queryset.restrict(request.user, 'change'), pk=pk)
        return render(request, self.template_name, {
            'object': engine,
            'form': forms.RunProcedureForm(),
            'return_url': engine.get_absolute_url(),
        })

    def post(self, request, pk):
        engine = get_object_or_404(self.queryset.restrict(request.user, 'change'), pk=pk)
        form = forms.RunProcedureForm(request.POST)
        if form.is_valid():
            try:
                _execution, run = dispatch_openbao_procedure(
                    engine=engine,
                    procedure_name=form.cleaned_data['procedure_name'],
                    user=request.user,
                    request=request,
                    params={
                        'restart_netbox': form.cleaned_data.get('restart_netbox', True),
                    },
                )
            except DjangoValidationError as exc:
                form.add_error(None, '; '.join(exc.messages))
            except PermissionDenied as exc:
                form.add_error(None, str(exc))
            else:
                messages.success(request, _('Queued {procedure}.').format(procedure=run.procedure_name))
                return redirect(run.get_absolute_url())
        return render(request, self.template_name, {
            'object': engine,
            'form': form,
            'return_url': engine.get_absolute_url(),
        })


@register_model_view(SecretEngine, 'add', detail=False)
@register_model_view(SecretEngine, 'edit')
class SecretEngineEditView(generic.ObjectEditView):
    queryset = SecretEngine.objects.all()
    form = forms.SecretEngineForm


@register_model_view(SecretEngine, 'delete')
class SecretEngineDeleteView(generic.ObjectDeleteView):
    queryset = SecretEngine.objects.all()


#
# Credential policies
#

@register_model_view(CredentialPolicy, 'list', path='', detail=False)
class CredentialPolicyListView(generic.ObjectListView):
    queryset = CredentialPolicy.objects.select_related('engine').annotate(
        credential_count=Count('credentials')
    )
    table = tables.CredentialPolicyTable
    filterset = filtersets.CredentialPolicyFilterSet
    filterset_form = forms.CredentialPolicyFilterForm


@register_model_view(CredentialPolicy)
class CredentialPolicyView(generic.ObjectView):
    queryset = CredentialPolicy.objects.select_related('engine')
    layout = layout.SimpleLayout(
        left_panels=[
            openbao_panels.CredentialPolicyPanel(),
            CustomFieldsPanel(),
            TagsPanel(),
        ],
        right_panels=[
            openbao_panels.PolicyCredentialPanel(),
        ],
    )


@register_model_view(CredentialPolicy, 'add', detail=False)
@register_model_view(CredentialPolicy, 'edit')
class CredentialPolicyEditView(generic.ObjectEditView):
    queryset = CredentialPolicy.objects.all()
    form = forms.CredentialPolicyForm


@register_model_view(CredentialPolicy, 'delete')
class CredentialPolicyDeleteView(generic.ObjectDeleteView):
    queryset = CredentialPolicy.objects.all()


#
# Credentials
#

@register_model_view(Credential, 'list', path='', detail=False)
class CredentialListView(generic.ObjectListView):
    queryset = Credential.objects.select_related('policy', 'engine').annotate(
        assignment_count=Count('assignments')
    )
    table = tables.CredentialTable
    filterset = filtersets.CredentialFilterSet
    filterset_form = forms.CredentialFilterForm


@register_model_view(Credential)
class CredentialView(generic.ObjectView):
    queryset = Credential.objects.select_related('policy', 'engine')
    layout = layout.SimpleLayout(
        left_panels=[
            openbao_panels.CredentialPanel(),
            openbao_panels.CredentialPublicMaterialPanel(),
            CustomFieldsPanel(),
            TagsPanel(),
        ],
        right_panels=[
            openbao_panels.CredentialRevealPanel(),
            openbao_panels.CredentialRotationPanel(),
            openbao_panels.CredentialStoragePanel(),
            openbao_panels.CredentialLifecyclePanel(),
            CommentsPanel(),
        ],
        bottom_panels=[
            openbao_panels.CredentialAssignmentPanel(),
            openbao_panels.AccessLogPanel(),
        ],
    )

    def get_extra_context(self, request, instance):
        # Drives the reveal panel: the button is only rendered for a user who
        # actually holds the permission on this object.
        return {
            'can_reveal': request.user.has_perm('netbox_openbao.reveal_credential', obj=instance),
            'can_rotate': request.user.has_perm('netbox_openbao.rotate_credential', obj=instance),
        }


@register_model_view(Credential, 'add', detail=False)
@register_model_view(Credential, 'edit')
class CredentialEditView(generic.ObjectEditView):
    """
    Standard NetBox edit view.

    The outer material owner wraps the unchanged generic post method. NetBox
    retains related-field restrictions, snapshots, alter_object and quick-add
    behavior; the owner additionally covers the framework's final commit.
    """

    queryset = Credential.objects.all()
    form = forms.CredentialForm

    def post(self, request, *args, **kwargs):
        from django.http import HttpResponse

        response = None
        owner = None
        try:
            with material_transaction() as owner:
                response = super().post(request, *args, **kwargs)
            return response
        except OpenBaoError:
            if owner is not None and owner.failed and response is not None and response.status_code == 200:
                return response  # Preserve the framework's sanitized form errors.
            return HttpResponse('The material transaction was refused or requires reconciliation.', status=503)


@register_model_view(Credential, 'delete')
class CredentialDeleteView(generic.ObjectDeleteView):
    queryset = Credential.objects.all()


@register_model_view(Credential, 'bulk_delete', path='delete', detail=False)
class CredentialBulkDeleteView(generic.BulkDeleteView):
    queryset = Credential.objects.select_related('policy', 'engine')
    filterset = filtersets.CredentialFilterSet
    table = tables.CredentialTable


class RevealThrottled(Exception):
    """A web UI reveal was refused by `reveal_rate_limit`."""

    def __init__(self, wait=None):
        # DRF returns `None` when it cannot compute the delay.
        self.wait = max(1, math.ceil(wait)) if wait else None
        super().__init__(self.message)

    @property
    def message(self):
        if self.wait is None:
            return _('Reveal rate limit reached. Try again later.')
        return _('Reveal rate limit reached. Try again in {seconds} seconds.').format(seconds=self.wait)


class _RevealBase(ObjectPermissionRequiredMixin, View):
    """
    Shared authorization and resolution for both reveal surfaces.

    Extracted rather than duplicated on purpose: two code paths to the same
    secret are two places for the permission check, the policy reason gate, and
    the `no-store` headers to drift apart, and drift on this path is a
    disclosure bug.

    POST-only. A GET-reachable reveal can be bookmarked, prefetched by the
    browser, followed by a link scanner, or replayed from history — all of
    which would fetch a secret without anyone deciding to.
    """

    queryset = Credential.objects.select_related('policy', 'engine')

    def get_required_permission(self):
        return 'netbox_openbao.reveal_credential'

    def resolve(self, request, pk):
        """Return `(credential, secret_data, ttl)`, or raise."""
        credential = get_object_or_404(self.queryset.restrict(request.user, 'reveal'), pk=pk)
        self.throttle(request, credential)
        data, ttl = reveal_material(
            credential, request.user, request=request, reason=request.POST.get('reason', ''),
        )
        return credential, data, ttl

    def throttle(self, request, credential):
        """
        Apply `reveal_rate_limit` to a web UI reveal.

        The same throttle class as the REST reveal actions, so its scope and
        cache key are the same and one user has one budget across both
        surfaces. A limit that only the API applied would be a limit that a
        browser session does not have.

        Runs after authorization, so an unauthorized request cannot consume
        the budget of anyone, and before the OpenBao read, so a refused request
        reads nothing.
        """
        throttle = RevealRateThrottle()
        if throttle.allow_request(request, self):
            return
        log_access(
            credential, request.user, AccessActionChoices.ACTION_REVEAL, success=False,
            reason=request.POST.get('reason', ''), message='Reveal rate limit reached.', request=request,
        )
        raise RevealThrottled(throttle.wait())

    @staticmethod
    def unstorable(response):
        response['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
        response['Pragma'] = 'no-cache'
        response['Expires'] = '0'
        return response


@register_model_view(Credential, 'reveal')
class CredentialRevealView(_RevealBase):
    """
    Full-page reveal, retained as the no-JavaScript fallback.

    The HTMX partial below is the normal path; this one still works with
    scripting disabled.
    """

    template_name = 'netbox_openbao/credential_reveal.html'

    def post(self, request, pk):
        try:
            credential, data, ttl = self.resolve(request, pk)
        except OpenBaoError as exc:
            messages.error(request, _('Could not read from OpenBao: {error}').format(error=exc))
            return redirect(reverse('plugins:netbox_openbao:credential', args=[pk]))
        except PermissionDenied as exc:
            # Raised by the policy tier's group gate in the service layer.
            # Rendered as a message rather than Django's 403 page so it reads
            # like the authorization decision it is, next to the credential it
            # concerns.
            messages.error(request, str(exc))
            return redirect(reverse('plugins:netbox_openbao:credential', args=[pk]))
        except DjangoValidationError as exc:
            messages.error(request, '; '.join(exc.messages))
            return redirect(reverse('plugins:netbox_openbao:credential', args=[pk]))
        except RevealThrottled as exc:
            messages.error(request, exc.message)
            return redirect(reverse('plugins:netbox_openbao:credential', args=[pk]))

        return self.unstorable(render(request, self.template_name, {
            'object': credential,
            'secret_data': data,
            'ttl': ttl,
        }))


@register_model_view(Credential, 'reveal-partial', path='reveal-partial')
class CredentialRevealPartialView(_RevealBase):
    """
    Reveal into the credential page over HTMX.

    Returns only the material fragment, which the panel swaps in place. Same
    authorization, same policy gate, same headers as the full-page view —
    because it is literally the same code.
    """

    template_name = 'netbox_openbao/partials/reveal_fragment.html'
    error_template_name = 'netbox_openbao/partials/reveal_error.html'

    def post(self, request, pk):
        try:
            credential, data, ttl = self.resolve(request, pk)
        except OpenBaoError as exc:
            return self.unstorable(render(request, self.error_template_name, {
                'message': _('Could not read from OpenBao: {error}').format(error=exc),
            }, status=502))
        except PermissionDenied as exc:
            # Caught rather than left to propagate: an uncaught PermissionDenied
            # returns Django's 403 page, and HTMX does not swap a non-2xx
            # response by default — so the panel would simply not update and
            # the refusal would be invisible.
            return self.unstorable(render(request, self.error_template_name, {
                'message': str(exc),
            }, status=403))
        except DjangoValidationError as exc:
            return self.unstorable(render(request, self.error_template_name, {
                'message': '; '.join(exc.messages),
            }, status=400))
        except RevealThrottled as exc:
            response = self.unstorable(render(request, self.error_template_name, {
                'message': exc.message,
            }, status=429))
            if exc.wait is not None:
                response['Retry-After'] = str(exc.wait)
            return response

        return self.unstorable(render(request, self.template_name, {
            'object': credential,
            'secret_data': data,
            'ttl': ttl,
        }))


class _StagedTransitionView(ObjectPermissionRequiredMixin, View):
    """
    Shared base for promote and discard.

    POST-only, like reveal: both change what every consumer of this credential
    receives, which is not something a link prefetch should be able to do.
    """

    queryset = Credential.objects.select_related('policy', 'engine')
    success_message = ''

    def get_required_permission(self):
        return 'netbox_openbao.rotate_credential'

    def apply(self, credential, request):
        raise NotImplementedError

    def post(self, request, pk):
        credential = get_object_or_404(self.queryset.restrict(request.user, 'rotate'), pk=pk)
        try:
            self.apply(credential, request)
        except OpenBaoError as exc:
            messages.error(request, _('Could not reach OpenBao: {error}').format(error=exc))
        except PermissionDenied as exc:
            messages.error(request, str(exc))
        except DjangoValidationError as exc:
            messages.error(request, '; '.join(exc.messages))
        else:
            messages.success(request, self.success_message.format(name=credential))
        return redirect(credential.get_absolute_url())


@register_model_view(Credential, 'promote')
class CredentialPromoteView(_StagedTransitionView):
    success_message = _('Promoted the staged version of {name}.')

    def apply(self, credential, request):
        promote_staged(
            credential,
            user=request.user,
            request=request,
            verified=bool(request.POST.get('verified')),
            note=request.POST.get('note', ''),
        )


@register_model_view(Credential, 'discard')
class CredentialDiscardView(_StagedTransitionView):
    success_message = _('Discarded the staged version of {name}.')

    def apply(self, credential, request):
        discard_staged(credential, user=request.user, request=request)


#
# Assignments
#

@register_model_view(CredentialAssignment, 'list', path='', detail=False)
class CredentialAssignmentListView(generic.ObjectListView):
    queryset = CredentialAssignment.objects.select_related('credential', 'assigned_object_type')
    table = tables.CredentialAssignmentTable
    filterset = filtersets.CredentialAssignmentFilterSet
    filterset_form = forms.CredentialAssignmentFilterForm


@register_model_view(CredentialAssignment)
class CredentialAssignmentView(generic.ObjectView):
    queryset = CredentialAssignment.objects.select_related('credential', 'assigned_object_type')
    layout = layout.SimpleLayout(
        left_panels=[
            openbao_panels.CredentialAssignmentDetailPanel(),
        ],
        right_panels=[
            CustomFieldsPanel(),
            TagsPanel(),
        ],
    )


@register_model_view(CredentialAssignment, 'add', detail=False)
@register_model_view(CredentialAssignment, 'edit')
class CredentialAssignmentEditView(generic.ObjectEditView):
    queryset = CredentialAssignment.objects.all()
    form = forms.CredentialAssignmentForm


@register_model_view(CredentialAssignment, 'delete')
class CredentialAssignmentDeleteView(generic.ObjectDeleteView):
    queryset = CredentialAssignment.objects.all()


@register_model_view(SSHPublicKey, 'list', path='', detail=False)
class SSHPublicKeyListView(generic.ObjectListView):
    queryset = SSHPublicKey.objects.select_related('user', 'application_service')
    table = tables.SSHPublicKeyTable
    filterset = filtersets.SSHPublicKeyFilterSet
    filterset_form = forms.SSHPublicKeyFilterForm


@register_model_view(SSHPublicKey)
class SSHPublicKeyView(generic.ObjectView):
    queryset = SSHPublicKey.objects.select_related('user', 'application_service')
    layout = layout.SimpleLayout(
        left_panels=[openbao_panels.SSHPublicKeyDetailPanel()],
        right_panels=[CustomFieldsPanel(), TagsPanel()],
    )


@register_model_view(SSHPublicKey, 'add', detail=False)
@register_model_view(SSHPublicKey, 'edit')
class SSHPublicKeyEditView(generic.ObjectEditView):
    queryset = SSHPublicKey.objects.all()
    form = forms.SSHPublicKeyForm


@register_model_view(SSHPublicKey, 'delete')
class SSHPublicKeyDeleteView(generic.ObjectDeleteView):
    queryset = SSHPublicKey.objects.all()


#
# Credential type schemas
#

@register_model_view(CredentialTypeSchema, 'list', path='', detail=False)
class CredentialTypeSchemaListView(generic.ObjectListView):
    queryset = CredentialTypeSchema.objects.all()
    table = tables.CredentialTypeSchemaTable
    filterset = filtersets.CredentialTypeSchemaFilterSet


@register_model_view(CredentialTypeSchema)
class CredentialTypeSchemaView(generic.ObjectView):
    queryset = CredentialTypeSchema.objects.all()
    layout = layout.SimpleLayout(
        left_panels=[
            openbao_panels.CredentialTypeSchemaPanel(),
            CustomFieldsPanel(),
            TagsPanel(),
        ],
        right_panels=[
            openbao_panels.CredentialTypeSchemaDefinitionPanel(),
        ],
    )


@register_model_view(CredentialTypeSchema, 'add', detail=False)
@register_model_view(CredentialTypeSchema, 'edit')
class CredentialTypeSchemaEditView(generic.ObjectEditView):
    queryset = CredentialTypeSchema.objects.all()
    form = forms.CredentialTypeSchemaForm


@register_model_view(CredentialTypeSchema, 'delete')
class CredentialTypeSchemaDeleteView(generic.ObjectDeleteView):
    queryset = CredentialTypeSchema.objects.all()


#
# Access log (read-only)
#

@register_model_view(OpenBaoAdministrationLog, 'list', path='', detail=False)
class OpenBaoAdministrationLogListView(generic.ObjectListView):
    queryset = OpenBaoAdministrationLog.objects.select_related('cluster', 'user')
    table = tables.OpenBaoAdministrationLogTable
    filterset = filtersets.OpenBaoAdministrationLogFilterSet
    actions = {}


@register_model_view(OpenBaoAdministrationLog)
class OpenBaoAdministrationLogView(generic.ObjectView):
    queryset = OpenBaoAdministrationLog.objects.select_related('cluster', 'user')
    layout = layout.SimpleLayout(
        left_panels=[openbao_panels.OpenBaoAdministrationLogPanel()],
    )

@register_model_view(CredentialAccessLog, 'list', path='', detail=False)
class CredentialAccessLogListView(generic.ObjectListView):
    queryset = CredentialAccessLog.objects.select_related('credential', 'user')
    table = tables.CredentialAccessLogTable
    filterset = filtersets.CredentialAccessLogFilterSet
    actions = {}


@register_model_view(CredentialAccessLog)
class CredentialAccessLogView(generic.ObjectView):
    queryset = CredentialAccessLog.objects.select_related('credential', 'user')
    layout = layout.SimpleLayout(
        left_panels=[
            openbao_panels.AccessLogDetailPanel(),
        ],
    )


class QuickAddSSHView(ObjectPermissionRequiredMixin, View):
    """
    Give a device or VM SSH access in one form.

    Reached from a button on the object's own page. Requires the permission to
    create credentials, since that is what it does — the service and assignment
    are consequences of it.
    """

    queryset = Credential.objects.all()
    template_name = 'netbox_openbao/quickadd_ssh.html'
    result_template_name = 'netbox_openbao/quickadd_ssh_result.html'

    def get_required_permission(self):
        return 'netbox_openbao.add_credential'

    def _target(self, app_label, model_name, pk):
        from django.apps import apps

        label = f'{app_label}.{model_name}'.lower()
        if label not in assignable_model_labels():
            raise Http404(f'Credentials may not be assigned to {label}.')
        try:
            model = apps.get_model(app_label, model_name)
        except LookupError:
            raise Http404(f'No such model: {label}') from None
        return get_object_or_404(model.objects.restrict(self.request.user, 'view'), pk=pk)

    def get(self, request, app_label, model_name, pk):
        target = self._target(app_label, model_name, pk)
        return render(request, self.template_name, {
            'target': target,
            'form': forms.QuickAddSSHForm(initial={'name': f'{target} ssh'}),
            'return_url': target.get_absolute_url(),
        })

    def post(self, request, app_label, model_name, pk):
        target = self._target(app_label, model_name, pk)
        form = forms.QuickAddSSHForm(request.POST)

        if form.is_valid():
            data = form.cleaned_data
            source = data['source']
            auth_method = data.get('auth_method') or 'keypair'
            try:
                credential, service, public_key = quick_add_ssh(
                    target,
                    data['policy'],
                    username=data['username'],
                    name=data.get('name') or None,
                    existing_credential=data.get('existing_credential') if source == 'reuse' else None,
                    private_key=data.get('private_key') if source == 'paste' else None,
                    passphrase=data.get('passphrase') if source == 'paste' else None,
                    password=data.get('password') if auth_method == 'password' else None,
                    auth_method=auth_method,
                    generate=(source == 'generate' and auth_method == 'keypair'),
                    key_type=data.get('key_type'),
                    port=data.get('port'),
                    service_template=data['service_template'],
                    service_name=data.get('service_name') or None,
                    ip_addresses=[data['ip_address']] if data.get('ip_address') else None,
                    new_ip_address=(data.get('new_ip_address') or '').strip() or None,
                    user=request.user,
                    request=request,
                )
            except OpenBaoError as exc:
                form.add_error(None, _('Could not write to OpenBao: {error}').format(error=exc))
            except DjangoPermissionDenied as exc:
                form.add_error(None, str(exc) or _('This action is not permitted.'))
            except DjangoValidationError as exc:
                form.add_error(None, '; '.join(exc.messages))
            else:
                if public_key:
                    # Shown once, so it can go straight into authorized_keys.
                    # The public half only — the private key never renders.
                    return render(request, self.result_template_name, {
                        'target': target,
                        'object': credential,
                        'service': service,
                        'public_key': public_key,
                    })
                messages.success(request, _('Added SSH access to {target}.').format(target=target))
                return redirect(target.get_absolute_url())

        return render(request, self.template_name, {
            'target': target,
            'form': form,
            'return_url': target.get_absolute_url(),
        })


#
# OpenBao procedure runs
#

@register_model_view(OpenBaoProcedureRun, 'list', path='', detail=False)
class OpenBaoProcedureRunListView(generic.ObjectListView):
    queryset = OpenBaoProcedureRun.objects.select_related('engine', 'initiated_by', 'rpc_execution')
    table = tables.OpenBaoProcedureRunTable
    filterset = filtersets.OpenBaoProcedureRunFilterSet
    filterset_form = forms.OpenBaoProcedureRunFilterForm


@register_model_view(OpenBaoProcedureRun)
class OpenBaoProcedureRunView(generic.ObjectView):
    queryset = OpenBaoProcedureRun.objects.select_related('engine', 'initiated_by', 'rpc_execution')
    layout = layout.SimpleLayout(
        left_panels=[
            openbao_panels.OpenBaoProcedureRunPanel(),
            CustomFieldsPanel(),
            TagsPanel(),
        ],
        right_panels=[
            openbao_panels.OpenBaoProcedureRunResultPanel(),
            CommentsPanel(),
        ],
    )


# ----------------------------------------------------------------------
# Settings
# ----------------------------------------------------------------------


@register_model_view(OpenBaoSettings, 'list', path='', detail=False)
class OpenBaoSettingsListView(ContentTypePermissionRequiredMixin, View):
    """Singleton dashboard showing effective defaults and every engine."""

    actions = ()

    ENGINE_FIELDS = (
        'backend', 'api_url', 'namespace', 'kv_mount', 'kv_version',
        'auth_method', 'tls_verify', 'ca_cert_path', 'host_device',
    )
    REQUIRED_ENGINE_FIELDS = frozenset({
        'backend', 'api_url', 'kv_mount', 'kv_version', 'auth_method', 'tls_verify',
    })

    def get_required_permission(self):
        return 'netbox_openbao.view_openbaosettings'

    @staticmethod
    def _setting_rows(saved):
        effective = saved or OpenBaoSettings()
        rows = []
        for name in (
            'path_prefix', 'assignable_models', 'assignable_models_deny',
            'store_public_material', 'reveal_rate_limit', 'reveal_ttl',
            'token_cache_ttl', 'audit_retention_days', 'allow_generation',
            'default_ssh_key_type', 'expiry_warning_days',
            *STATIC_INTERVAL_SETTINGS,
        ):
            field = OpenBaoSettings._meta.get_field(name)
            rows.append({
                'name': name,
                'label': field.verbose_name,
                'value': getattr(effective, name),
                'source': 'saved' if saved else 'default',
                'required': not field.blank,
                'description': field.help_text or field.verbose_name,
            })
        return rows

    @staticmethod
    def _auth_status(connection, material):
        def configured(name):
            return bool(material and material.is_configured(name))

        if connection.backend == BackendChoices.BACKEND_BROKER:
            required = ('client_cert', 'client_key')
            label = 'Broker mTLS'
        elif connection.auth_method == AuthMethodChoices.METHOD_APPROLE:
            required = ('role_id', 'secret_id')
            label = 'AppRole'
        elif connection.auth_method == AuthMethodChoices.METHOD_TOKEN:
            required = ('token',)
            label = 'Token'
        elif connection.auth_method == AuthMethodChoices.METHOD_KUBERNETES:
            required = ('k8s_role',)
            label = 'Kubernetes'
        else:
            required = ('client_cert', 'client_key')
            label = 'Certificate'
        missing = [name for name in required if not configured(name)]
        return {
            'record': material,
            'label': label,
            'message': (
                f'{label}: configured'
                if not missing
                else f'{label}: {", ".join(missing)} missing - required'
            ),
            'complete': not missing,
            'fields': [
                {
                    'name': name,
                    'configured': configured(name),
                    'required': name in required,
                }
                for name in AUTH_MATERIAL_FIELDS
            ],
        }

    @classmethod
    def _engine_parameter_rows(cls, engines, visible_devices):
        rows = []
        for engine in engines:
            for name in cls.ENGINE_FIELDS:
                field = SecretEngine._meta.get_field(name)
                if name == 'host_device':
                    device = visible_devices.get(engine.host_device_id)
                    value = str(device) if device else '—'
                else:
                    value = getattr(engine, name)
                if value in ('', None):
                    value = '—'
                rows.append({
                    'engine': engine,
                    'name': name,
                    'value': value,
                    'source': 'saved',
                    'required': name in cls.REQUIRED_ENGINE_FIELDS,
                    'description': field.help_text or field.verbose_name,
                })
        return rows

    def get(self, request):
        saved = OpenBaoSettings.objects.restrict(request.user, 'view').first()
        if saved is None and OpenBaoSettings.objects.exists():
            raise Http404
        engines = list(SecretEngine.objects.restrict(request.user, 'view'))
        engine_ids = {engine.pk for engine in engines}
        visible_devices = {
            device.pk: device
            for device in Device.objects.restrict(request.user, 'view').filter(
                pk__in={engine.host_device_id for engine in engines if engine.host_device_id}
            )
        }
        materials = list(EngineAuthMaterial.objects.restrict(request.user, 'view'))
        changeable_material_ids = set(
            EngineAuthMaterial.objects.restrict(request.user, 'change').values_list('pk', flat=True)
        )
        engine_material = {material.engine_id: material for material in materials if material.engine_id}
        policy_material = {material.policy_id: material for material in materials if material.policy_id}
        cluster_material = {material.cluster_id: material for material in materials if material.cluster_id}

        scoped_auth_rows = []
        for engine in engines:
            if material := engine_material.get(engine.pk):
                auth = self._auth_status(engine, material)
                auth['can_change'] = material.pk in changeable_material_ids
                scoped_auth_rows.append({
                    'owner': engine,
                    'owner_type': 'Engine',
                    'owner_parameter': 'engine',
                    'auth': auth,
                })
        policies = CredentialPolicy.objects.restrict(request.user, 'view').select_related('engine').filter(
            engine_id__in=engine_ids,
        )
        for policy in policies:
            own_material = policy_material.get(policy.pk)
            inherited_material = engine_material.get(policy.engine_id)
            if own_material is None and inherited_material is None:
                continue
            auth = self._auth_status(policy.engine, own_material or inherited_material)
            auth['can_change'] = bool(
                own_material and own_material.pk in changeable_material_ids
            )
            if own_material is None:
                auth['message'] = f'Uses engine identity; {auth["message"]}'
                auth['record'] = None
            scoped_auth_rows.append({
                'owner': policy,
                'owner_type': 'Policy override',
                'owner_parameter': 'policy',
                'auth': auth,
            })
        for cluster in OpenBaoCluster.objects.restrict(request.user, 'view'):
            material = cluster_material.get(cluster.pk)
            if material is None:
                continue
            auth = self._auth_status(cluster, material)
            auth['can_change'] = material.pk in changeable_material_ids
            scoped_auth_rows.append({
                'owner': cluster,
                'owner_type': 'Cluster',
                'owner_parameter': 'cluster',
                'auth': auth,
            })
        return render(request, 'netbox_openbao/settings_dashboard.html', {
            'settings': saved,
            'setting_rows': self._setting_rows(saved),
            'scoped_auth_rows': scoped_auth_rows,
            'engine_parameter_rows': self._engine_parameter_rows(engines, visible_devices),
            'can_edit_settings': (
                OpenBaoSettings.objects.restrict(request.user, 'change').filter(pk=saved.pk).exists()
                if saved else request.user.has_perm('netbox_openbao.add_openbaosettings')
            ),
            'can_add_engine': request.user.has_perm('netbox_openbao.add_secretengine'),
            'can_add_auth': request.user.has_perm('netbox_openbao.add_engineauthmaterial'),
        })


@register_model_view(OpenBaoSettings)
class OpenBaoSettingsView(generic.ObjectView):
    queryset = OpenBaoSettings.objects.all()
    layout = layout.SimpleLayout(
        left_panels=[
            openbao_panels.OpenBaoSettingsPanel(),
            CustomFieldsPanel(),
            TagsPanel(),
        ],
        right_panels=[
            openbao_panels.OpenBaoSettingsSourcePanel(),
        ],
    )

    def get(self, request, *args, **kwargs):
        return redirect('plugins:netbox_openbao:openbaosettings_list')


@register_model_view(OpenBaoSettings, 'add', detail=False)
@register_model_view(OpenBaoSettings, 'edit')
class OpenBaoSettingsEditView(generic.ObjectEditView):
    """
    Edit the settings row, recording the change where reveals are recorded.

    `change_openbaosettings` is a security-sensitive permission rather than an
    administrative convenience: it can widen `reveal_rate_limit`, which is the
    control bounding how fast a leaked API token drains the store, and it can
    turn off `store_public_material` or repoint `path_prefix`. NetBox's
    changelog records *what* changed; this also records it in
    `CredentialAccessLog`, so an operator reconstructing an incident sees the
    change in the same timeline as the reveals it governed.

    `form.save()` is hooked rather than `post()` reimplemented — the generic
    view already wraps it in a transaction and supplies `restrict_form_fields()`,
    changelog snapshots, and `alter_object()`, all of which an earlier revision
    of this plugin lost by overriding `post()`.
    """

    queryset = OpenBaoSettings.objects.all()
    form = forms.OpenBaoSettingsForm


@register_model_view(OpenBaoSettings, 'delete')
class OpenBaoSettingsDeleteView(generic.ObjectDeleteView):
    """
    Deletion is refused by the model while credentials exist.

    That refusal lives on the model rather than here, so the API and a direct
    ORM delete are held to it too — deleting the row restores model defaults.
    """

    queryset = OpenBaoSettings.objects.all()
