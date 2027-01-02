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

import com.google.common.collect.ImmutableSet;
import org.junit.Before;
import org.junit.Test;

import org.opensearch.action.ActionRequest;
import org.opensearch.action.search.MultiSearchRequest;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.cluster.ClusterState;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.security.privileges.DashboardsMultiTenancyConfiguration;
import org.opensearch.security.privileges.DocumentAllowList;
import org.opensearch.security.privileges.PrivilegesEvaluationContext;
import org.opensearch.security.privileges.TenantPrivileges;
import org.opensearch.security.privileges.actionlevel.legacy.IndexResolverReplacer.Resolved;
import org.opensearch.security.privileges.actionlevel.legacy.PrivilegesInterceptor.ReplaceResult;
import org.opensearch.security.securityconf.impl.v7.ConfigV7;
import org.opensearch.security.user.User;
import org.opensearch.threadpool.ThreadPool;

import static org.opensearch.security.privileges.actionlevel.legacy.PrivilegesInterceptor.ACCESS_DENIED_REPLACE_RESULT;
import static org.opensearch.security.privileges.actionlevel.legacy.PrivilegesInterceptor.ACCESS_GRANTED_REPLACE_RESULT;
import static org.opensearch.security.privileges.actionlevel.legacy.PrivilegesInterceptor.CONTINUE_EVALUATION_REPLACE_RESULT;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

public class PrivilegesInterceptorTest {
    private static final String INDEX = ".dashboards";
    private static final String TENANT_ALIAS = INDEX + "_" + "Team A".hashCode() + "_teama";
    private final ConfigV7.Kibana config = new ConfigV7.Kibana();
    private final TenantPrivileges privileges = mock(TenantPrivileges.class);
    private final PrivilegesEvaluationContext context = mock(PrivilegesEvaluationContext.class);
    private final ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
    private PrivilegesInterceptor interceptor;

    @Before
    public void setup() {
        config.index = INDEX;
        config.multitenancy_enabled = true;
        ThreadPool pool = mock(ThreadPool.class);
        when(pool.getThreadContext()).thenReturn(threadContext);
        interceptor = new PrivilegesInterceptor(
            null,
            () -> ClusterState.EMPTY_STATE,
            null,
            pool,
            () -> privileges,
            () -> new DashboardsMultiTenancyConfiguration(config)
        );
    }

    @Test
    public void globalTenantRequiresPermissionAndContinuesWithoutRewriting() {
        SearchRequest request = new SearchRequest(INDEX);
        assertSame(ACCESS_DENIED_REPLACE_RESULT, evaluate(request, null, INDEX));
        when(privileges.hasTenantPrivilege(context, "global_tenant", TenantPrivileges.ActionType.READ)).thenReturn(true);
        assertSame(CONTINUE_EVALUATION_REPLACE_RESULT, evaluate(request, "", INDEX));
        assertArrayEquals(new String[] { INDEX }, request.indices());
        assertTrue(DocumentAllowList.get(threadContext).isEmpty());
    }

    @Test
    public void namedTenantRewritesOnlyAfterAuthorization() {
        SearchRequest request = new SearchRequest(INDEX);
        assertSame(ACCESS_DENIED_REPLACE_RESULT, evaluate(request, "Team A", INDEX));
        assertArrayEquals(new String[] { INDEX }, request.indices());
        assertTrue(DocumentAllowList.get(threadContext).isEmpty());

        when(privileges.hasTenantPrivilege(context, "Team A", TenantPrivileges.ActionType.READ)).thenReturn(true);
        ReplaceResult result = evaluate(request, "Team A", INDEX);
        assertFalse(result.continueEvaluation);
        assertFalse(result.accessDenied);
        assertArrayEquals(new String[] { TENANT_ALIAS }, request.indices());
        assertTrue(DocumentAllowList.get(threadContext).isAllowed(TENANT_ALIAS, DocumentAllowList.ANY_DOCUMENT_ID));
    }

    @Test
    public void explicitPrivateTenantIsCheckedBeforeServerExemption() {
        config.server_username = "alice";
        config.private_tenant_enabled = false;
        SearchRequest request = new SearchRequest(INDEX);
        assertSame(ACCESS_DENIED_REPLACE_RESULT, evaluate(request, "__user__", INDEX));
        assertSame(CONTINUE_EVALUATION_REPLACE_RESULT, evaluate(request, "Team A", INDEX));
        config.multitenancy_enabled = false;
        assertSame(CONTINUE_EVALUATION_REPLACE_RESULT, evaluate(request, "__user__", INDEX));
        verifyNoInteractions(privileges);
    }

    @Test
    public void privateTenantUsesUserNameWithoutTenantPermissionLookup() {
        SearchRequest request = new SearchRequest(INDEX);
        ReplaceResult result = evaluate(request, "__user__", INDEX);
        assertFalse(result.continueEvaluation);
        assertFalse(result.accessDenied);
        assertArrayEquals(new String[] { INDEX + "_" + "alice".hashCode() + "_alice" }, request.indices());
        verifyNoInteractions(privileges);
    }

    @Test
    public void alreadyResolvedTenantIndexIsCheckedBeforeMultiSearchRestrictions() {
        String backingIndex = TENANT_ALIAS + "_1";
        MultiSearchRequest request = new MultiSearchRequest().add(new SearchRequest(backingIndex));
        assertSame(ACCESS_DENIED_REPLACE_RESULT, evaluate(request, "Team A", backingIndex));
        when(privileges.hasTenantPrivilege(context, "Team A", TenantPrivileges.ActionType.READ)).thenReturn(true);
        assertSame(ACCESS_GRANTED_REPLACE_RESULT, evaluate(request, "Team A", backingIndex));
        assertArrayEquals(new String[] { backingIndex }, request.requests().get(0).indices());
    }

    @Test
    public void directSearchWithoutTenantPermissionFallsThroughToIndexPermissions() {
        SearchRequest request = new SearchRequest(TENANT_ALIAS);
        assertSame(CONTINUE_EVALUATION_REPLACE_RESULT, evaluate(request, "Team A", TENANT_ALIAS));
        assertArrayEquals(new String[] { TENANT_ALIAS }, request.indices());
        assertTrue(DocumentAllowList.get(threadContext).isEmpty());
    }

    @Test
    public void multiSearchChecksExplicitTargetsOnly() {
        MultiSearchRequest request = new MultiSearchRequest().add(new SearchRequest("*"));
        assertSame(CONTINUE_EVALUATION_REPLACE_RESULT, evaluate(request, "Team A", "*"));
        MultiSearchRequest wildcard = new MultiSearchRequest().add(new SearchRequest(INDEX + "*"));
        Resolved expanded = new Resolved(
            ImmutableSet.of(),
            ImmutableSet.of(TENANT_ALIAS, INDEX),
            ImmutableSet.of(INDEX + "*"),
            ImmutableSet.of(),
            Map.of(),
            SearchRequest.DEFAULT_INDICES_OPTIONS
        );
        assertSame(CONTINUE_EVALUATION_REPLACE_RESULT, evaluate(wildcard, "Team A", expanded));

        MultiSearchRequest mixed = new MultiSearchRequest().add(new SearchRequest(TENANT_ALIAS)).add(new SearchRequest("other"));
        assertSame(ACCESS_DENIED_REPLACE_RESULT, evaluate(mixed, "Team A", TENANT_ALIAS, "other"));
        verifyNoInteractions(privileges);
    }

    @Test
    public void dashboardsAliasRewritesEvenWhenResolvedToABackingIndex() {
        SearchRequest request = new SearchRequest(INDEX);
        Resolved resolved = new Resolved(
            ImmutableSet.of(INDEX),
            ImmutableSet.of(INDEX + "_1"),
            ImmutableSet.of(INDEX),
            ImmutableSet.of(),
            Map.of(),
            SearchRequest.DEFAULT_INDICES_OPTIONS
        );
        ReplaceResult result = evaluate(request, "alice", resolved);
        assertFalse(result.continueEvaluation);
        assertFalse(result.accessDenied);
        assertArrayEquals(new String[] { INDEX + "_" + "alice".hashCode() + "_alice" }, request.indices());
        verifyNoInteractions(privileges);
    }

    private ReplaceResult evaluate(ActionRequest request, String tenant, String... indices) {
        ImmutableSet<String> names = ImmutableSet.copyOf(indices);
        Resolved resolved = new Resolved(
            ImmutableSet.of(),
            names,
            names,
            ImmutableSet.of(),
            Map.of(),
            SearchRequest.DEFAULT_INDICES_OPTIONS
        );
        return evaluate(request, tenant, resolved);
    }

    private ReplaceResult evaluate(ActionRequest request, String tenant, Resolved resolved) {
        String action = request instanceof MultiSearchRequest ? "indices:data/read/msearch" : "indices:data/read/search";
        return interceptor.replaceDashboardsIndex(request, action, new User("alice").withRequestedTenant(tenant), resolved, context);
    }
}
