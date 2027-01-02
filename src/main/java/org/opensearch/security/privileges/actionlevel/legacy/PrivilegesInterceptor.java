/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 *
 * Modifications Copyright OpenSearch Contributors. See
 * GitHub history for details.
 */

package org.opensearch.security.privileges.actionlevel.legacy;

import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

import com.google.common.collect.ImmutableMap;
import com.google.common.collect.ImmutableSet;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.OpenSearchException;
import org.opensearch.action.ActionRequest;
import org.opensearch.action.DocWriteRequest;
import org.opensearch.action.IndicesRequest.Replaceable;
import org.opensearch.action.admin.indices.alias.Alias;
import org.opensearch.action.admin.indices.create.CreateIndexRequest;
import org.opensearch.action.admin.indices.create.CreateIndexRequestBuilder;
import org.opensearch.action.admin.indices.mapping.get.GetFieldMappingsIndexRequest;
import org.opensearch.action.admin.indices.mapping.get.GetFieldMappingsRequest;
import org.opensearch.action.admin.indices.refresh.RefreshRequest;
import org.opensearch.action.bulk.BulkRequest;
import org.opensearch.action.delete.DeleteRequest;
import org.opensearch.action.get.MultiGetRequest;
import org.opensearch.action.get.MultiGetRequest.Item;
import org.opensearch.action.index.IndexRequest;
import org.opensearch.action.search.MultiSearchRequest;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.support.replication.ReplicationRequest;
import org.opensearch.action.support.single.shard.SingleShardRequest;
import org.opensearch.action.termvectors.MultiTermVectorsRequest;
import org.opensearch.action.termvectors.TermVectorsRequest;
import org.opensearch.action.update.UpdateRequest;
import org.opensearch.cluster.ClusterState;
import org.opensearch.cluster.metadata.IndexAbstraction;
import org.opensearch.cluster.metadata.IndexMetadata;
import org.opensearch.cluster.metadata.IndexNameExpressionResolver;
import org.opensearch.security.privileges.DashboardsMultiTenancyConfiguration;
import org.opensearch.security.privileges.DocumentAllowList;
import org.opensearch.security.privileges.PrivilegesEvaluationContext;
import org.opensearch.security.privileges.TenantPrivileges;
import org.opensearch.security.privileges.actionlevel.legacy.IndexResolverReplacer.Resolved;
import org.opensearch.security.user.User;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.client.Client;

public class PrivilegesInterceptor {

    public static final PrivilegesInterceptor.ReplaceResult CONTINUE_EVALUATION_REPLACE_RESULT = new PrivilegesInterceptor.ReplaceResult(
        true,
        false,
        null
    );
    public static final PrivilegesInterceptor.ReplaceResult ACCESS_DENIED_REPLACE_RESULT = new PrivilegesInterceptor.ReplaceResult(
        false,
        true,
        null
    );
    public static final PrivilegesInterceptor.ReplaceResult ACCESS_GRANTED_REPLACE_RESULT = new PrivilegesInterceptor.ReplaceResult(
        false,
        false,
        null
    );

    private static final String USER_TENANT = "__user__";
    private static final String EMPTY_STRING = "";
    private static final Map<String, Object> KIBANA_INDEX_SETTINGS = ImmutableMap.of(
        IndexMetadata.SETTING_NUMBER_OF_SHARDS,
        1,
        IndexMetadata.SETTING_AUTO_EXPAND_REPLICAS,
        "0-1"
    );

    private static final ImmutableSet<String> READ_ONLY_ALLOWED_ACTIONS = ImmutableSet.of(
        "indices:admin/get",
        "indices:data/read/get",
        "indices:data/read/search",
        "indices:data/read/msearch",
        "indices:data/read/mget",
        "indices:data/read/mget[shard]"
    );

    protected final Logger log = LogManager.getLogger(this.getClass());

    private final Supplier<TenantPrivileges> tenantPrivilegesSupplier;
    private final Supplier<DashboardsMultiTenancyConfiguration> multiTenancyConfigurationSupplier;
    private final IndexNameExpressionResolver resolver;
    private final Supplier<ClusterState> clusterStateSupplier;
    private final Client client;
    private final ThreadPool threadPool;

    public PrivilegesInterceptor(
        IndexNameExpressionResolver resolver,
        Supplier<ClusterState> clusterStateSupplier,
        Client client,
        ThreadPool threadPool,
        Supplier<TenantPrivileges> tenantPrivilegesSupplier,
        Supplier<DashboardsMultiTenancyConfiguration> multiTenancyConfigurationSupplier
    ) {
        this.resolver = resolver;
        this.clusterStateSupplier = clusterStateSupplier;
        this.client = client;
        this.threadPool = threadPool;
        this.tenantPrivilegesSupplier = tenantPrivilegesSupplier;
        this.multiTenancyConfigurationSupplier = multiTenancyConfigurationSupplier;
    }

    /**
     * A grant or denial ends privilege evaluation. Otherwise the caller continues its normal checks.
     * Only a top-level Dashboards request for a non-global tenant needs rewriting.
     */
    public ReplaceResult replaceDashboardsIndex(
        final ActionRequest request,
        final String action,
        final User user,
        final Resolved requestedResolved,
        final PrivilegesEvaluationContext context
    ) {
        DashboardsMultiTenancyConfiguration config = multiTenancyConfigurationSupplier.get();
        if (!config.multitenancyEnabled()) {
            return CONTINUE_EVALUATION_REPLACE_RESULT;
        }

        String requestedTenant = user.getRequestedTenant();
        // The explicit private tenant selector is checked even for the Dashboards server user.
        if (USER_TENANT.equals(requestedTenant) && !config.privateTenantEnabled()) {
            return ACCESS_DENIED_REPLACE_RESULT;
        }
        if (user.getName().equals(config.dashboardsServerUsername()) || requestedResolved.isLocalAll()) {
            return CONTINUE_EVALUATION_REPLACE_RESULT;
        }

        String dashboardsIndex = config.dashboardsIndex();
        boolean dashboardsIndexOnly = resolveToDashboardsIndexOrAlias(requestedResolved, dashboardsIndex);
        TenantPrivileges.ActionType actionType = getActionTypeForAction(action);

        // The global tenant keeps the original index and still goes through normal privilege evaluation.
        if (requestedTenant == null || requestedTenant.isEmpty()) {
            if (dashboardsIndexOnly && !tenantPrivilegesSupplier.get().hasTenantPrivilege(context, "global_tenant", actionType)) {
                return ACCESS_DENIED_REPLACE_RESULT;
            }
            return CONTINUE_EVALUATION_REPLACE_RESULT;
        }

        boolean privateTenant = USER_TENANT.equals(requestedTenant) || user.getName().equals(requestedTenant);
        String tenant = privateTenant ? user.getName() : requestedTenant;
        String tenantAlias = tenantAliasName(dashboardsIndex, tenant);
        Set<String> indices = requestedResolved.getAllIndices();
        boolean targetsTenantIndex = indices.size() == 1 && indices.iterator().next().startsWith(tenantAlias);

        boolean hasTenantAccess = (dashboardsIndexOnly || targetsTenantIndex)
            && (privateTenant || tenantPrivilegesSupplier.get().hasTenantPrivilege(context, tenant, actionType));

        // A sub-request may already target the tenant alias or its backing index.
        if (targetsTenantIndex && hasTenantAccess) {
            return ACCESS_GRANTED_REPLACE_RESULT;
        }

        if (dashboardsIndexOnly) {
            if (!hasTenantAccess) {
                return ACCESS_DENIED_REPLACE_RESULT;
            }
            // This grant bypasses index privileges, so DLS/FLS needs the rewritten target on the allow list.
            applyDocumentAllowList(tenantAlias);
            return newAccessGrantedReplaceResult(replaceIndex(request, dashboardsIndex, tenantAlias));
        }

        if (multiRequestExplicitlyTargetsTenantIndex(request, requestedResolved, dashboardsIndex)) {
            return ACCESS_DENIED_REPLACE_RESULT;
        }
        return CONTINUE_EVALUATION_REPLACE_RESULT;
    }

    private static boolean multiRequestExplicitlyTargetsTenantIndex(ActionRequest request, Resolved resolved, String dashboardsIndex) {
        if (!(request instanceof BulkRequest
            || request instanceof MultiGetRequest
            || request instanceof MultiSearchRequest
            || request instanceof MultiTermVectorsRequest)) {
            return false;
        }

        // Broad queries may resolve to tenant indices that the caller never explicitly requested.
        String prefix = dashboardsIndex + "_";
        for (String index : resolved.getOriginalRequested()) {
            if (index.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    private void applyDocumentAllowList(String indexName) {
        DocumentAllowList documentAllowList = new DocumentAllowList();
        documentAllowList.add(indexName, DocumentAllowList.ANY_DOCUMENT_ID);
        IndexAbstraction indexAbstraction = clusterStateSupplier.get().getMetadata().getIndicesLookup().get(indexName);

        if (indexAbstraction instanceof IndexAbstraction.Alias) {
            for (IndexMetadata index : ((IndexAbstraction.Alias) indexAbstraction).getIndices()) {
                documentAllowList.add(index.getIndex().getName(), DocumentAllowList.ANY_DOCUMENT_ID);
            }
        }

        documentAllowList.applyTo(threadPool.getThreadContext());
    }

    static TenantPrivileges.ActionType getActionTypeForAction(String action) {
        if (READ_ONLY_ALLOWED_ACTIONS.contains(action)) {
            return TenantPrivileges.ActionType.READ;
        } else {
            return TenantPrivileges.ActionType.WRITE;
        }
    }

    private String getConcreteIndexName(String name, Map<String, IndexAbstraction> indicesLookup) {
        for (int i = 1; i < Integer.MAX_VALUE; i++) {
            String concreteName = name.concat("_" + i);
            if (indicesLookup.get(concreteName) == null) {
                return concreteName;
            }
        }
        log.warn("Can not find a suitable name for kibana multi-tenant index {}", name);
        return null;

    }

    private CreateIndexRequestBuilder newCreateIndexRequestBuilderIfAbsent(final String name) {
        final Map<String, IndexAbstraction> indicesLookup = clusterStateSupplier.get().getMetadata().getIndicesLookup();
        IndexAbstraction indexAbstraction = indicesLookup.get(name);
        if (indexAbstraction != null) {
            if (indexAbstraction.getType() == IndexAbstraction.Type.ALIAS) {
                log.debug("Alias {} already exists", name);
            } else {
                log.warn("Can not create kibana multi-tenant alias {} as an index with the same name already exists", name);
            }
            return null;
        }
        String concreteName = getConcreteIndexName(name, indicesLookup);
        if (concreteName != null) {
            return client.admin()
                .indices()
                .prepareCreate(concreteName)
                .addAlias(new Alias(name))
                .setSettings(KIBANA_INDEX_SETTINGS)
                .setCause("auto(multi-tenant)");
        }
        return null;
    }

    private CreateIndexRequestBuilder replaceIndex(final ActionRequest request, final String oldIndexName, final String newIndexName) {
        boolean kibOk = false;
        CreateIndexRequestBuilder createIndexRequestBuilder = null;

        if (log.isDebugEnabled()) {
            log.debug("{} index will be replaced with {} in this {} request", oldIndexName, newIndexName, request.getClass().getName());
        }

        String[] newIndexNames = new String[] { newIndexName };

        // CreateIndexRequest
        if (request instanceof CreateIndexRequest) {
            String concreteName = getConcreteIndexName(newIndexName, clusterStateSupplier.get().getMetadata().getIndicesLookup());
            if (concreteName != null) {
                // use new name for alias and suffixed index name
                ((CreateIndexRequest) request).index(concreteName).alias(new Alias(newIndexName));
            } else {
                ((CreateIndexRequest) request).index(newIndexName);
            }
            kibOk = true;
        } else if (request instanceof BulkRequest) {
            BulkRequest bulkRequest = (BulkRequest) request;
            for (DocWriteRequest<?> ar : bulkRequest.requests()) {

                if (ar instanceof DeleteRequest) {
                    ((DeleteRequest) ar).index(newIndexName);
                }

                if (ar instanceof IndexRequest) {
                    ((IndexRequest) ar).index(newIndexName);
                }

                if (ar instanceof UpdateRequest) {
                    ((UpdateRequest) ar).index(newIndexName);
                }
            }

            // Please see comment for DeleteRequest below. Multi-tenant index may be auto created for any type of
            // DocWriteRequest
            if (!bulkRequest.requests().isEmpty()) {
                createIndexRequestBuilder = newCreateIndexRequestBuilderIfAbsent(newIndexName);
            }

            kibOk = true;

        } else if (request instanceof MultiGetRequest) {

            for (Item item : ((MultiGetRequest) request).getItems()) {
                item.index(newIndexName);
            }

            kibOk = true;

        } else if (request instanceof MultiSearchRequest) {

            for (SearchRequest ar : ((MultiSearchRequest) request).requests()) {
                ar.indices(newIndexNames);
            }

            kibOk = true;

        } else if (request instanceof MultiTermVectorsRequest) {

            for (TermVectorsRequest ar : (Iterable<TermVectorsRequest>) () -> ((MultiTermVectorsRequest) request).iterator()) {
                ar.index(newIndexName);
            }

            kibOk = true;
        } else if (request instanceof UpdateRequest) {
            ((UpdateRequest) request).index(newIndexName);
            createIndexRequestBuilder = newCreateIndexRequestBuilderIfAbsent(newIndexName);
            kibOk = true;
        } else if (request instanceof IndexRequest) {
            createIndexRequestBuilder = newCreateIndexRequestBuilderIfAbsent(newIndexName);
            ((IndexRequest) request).index(newIndexName);
            kibOk = true;
        } else if (request instanceof DeleteRequest) {
            ((DeleteRequest) request).index(newIndexName);
            // Usually only IndexRequest and UpdateRequest auto create index if it does not exist,
            // but custom DeleteRequest can also auto create index (see TransportBulkAction.doInternalExecute()).
            // It should be OK to create the index in a rare cases where it would not be created otherwise to minimize
            // the risk of auto create that will create the tenant index without the alias.
            createIndexRequestBuilder = newCreateIndexRequestBuilderIfAbsent(newIndexName);
            kibOk = true;
        } else if (request instanceof SingleShardRequest) {
            ((SingleShardRequest<?>) request).index(newIndexName);
            kibOk = true;
        } else if (request instanceof RefreshRequest) {
            ((RefreshRequest) request).indices(newIndexNames); // ???
            kibOk = true;
        } else if (request instanceof ReplicationRequest) {
            ((ReplicationRequest<?>) request).index(newIndexName);
            kibOk = true;
        } else if (request instanceof Replaceable) {
            Replaceable replaceableRequest = (Replaceable) request;
            replaceableRequest.indices(newIndexNames);
            kibOk = true;
        } else if (request instanceof GetFieldMappingsIndexRequest || request instanceof GetFieldMappingsRequest) {
            kibOk = true;
        } else {
            log.warn("Dont know what to do (1) with {}", request.getClass());
        }

        if (!kibOk) {
            log.warn("Dont know what to do (2) with {}", request.getClass());
        }
        return createIndexRequestBuilder;
    }

    private String tenantAliasName(final String originalDashboardsIndex, final String tenant) {

        if (tenant == null) {
            throw new OpenSearchException("tenant must not be null here");
        }

        return originalDashboardsIndex + "_" + tenant.hashCode() + "_" + tenant.toLowerCase().replaceAll("[^a-z0-9]+", EMPTY_STRING);
    }

    private static boolean resolveToDashboardsIndexOrAlias(final Resolved requestedResolved, final String dashboardsIndexName) {
        final Set<String> allIndices = requestedResolved.getAllIndices();
        if (allIndices.size() == 1 && allIndices.iterator().next().equals(dashboardsIndexName)) {
            return true;
        }
        final Set<String> aliases = requestedResolved.getAliases();
        return (aliases.size() == 1 && aliases.iterator().next().equals(dashboardsIndexName));
    }

    protected static ReplaceResult newAccessGrantedReplaceResult(CreateIndexRequestBuilder createIndexRequestBuilder) {
        return new ReplaceResult(false, false, createIndexRequestBuilder);
    }

    public static class ReplaceResult {
        public final boolean continueEvaluation;
        public final boolean accessDenied;
        public final CreateIndexRequestBuilder createIndexRequestBuilder;

        private ReplaceResult(boolean continueEvaluation, boolean accessDenied, CreateIndexRequestBuilder createIndexRequestBuilder) {
            this.continueEvaluation = continueEvaluation;
            this.accessDenied = accessDenied;
            this.createIndexRequestBuilder = createIndexRequestBuilder;
        }

        @Override
        public String toString() {
            return "ReplaceResult{"
                + "continueEvaluation="
                + continueEvaluation
                + ", accessDenied="
                + accessDenied
                + ", createIndexRequestBuilder="
                + createIndexRequestBuilder
                + '}';
        }
    }

}
