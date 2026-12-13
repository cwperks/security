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

package org.opensearch.security.filter;

import java.util.Arrays;
import java.util.Collection;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import com.carrotsearch.randomizedtesting.annotations.ParametersFactory;
import com.google.common.collect.ImmutableSet;
import org.apache.lucene.tests.util.LuceneTestCase;
import org.junit.Test;

import org.opensearch.OpenSearchSecurityException;
import org.opensearch.action.search.SearchAction;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.support.ActionRequestMetadata;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.settings.Settings;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.action.ActionResponse;
import org.opensearch.security.auditlog.AuditLog;
import org.opensearch.security.auth.PrincipalExtractor;
import org.opensearch.security.configuration.AdminDNs;
import org.opensearch.security.configuration.CompatConfig;
import org.opensearch.security.configuration.DlsFlsRequestValve;
import org.opensearch.security.http.XFFResolver;
import org.opensearch.security.privileges.PrivilegesConfiguration;
import org.opensearch.security.privileges.PrivilegesEvaluationContext;
import org.opensearch.security.privileges.PrivilegesEvaluator;
import org.opensearch.security.privileges.PrivilegesEvaluatorResponse;
import org.opensearch.security.privileges.ResourceAccessEvaluator;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.support.WildcardMatcher;
import org.opensearch.security.user.User;
import org.opensearch.threadpool.ThreadPool;

import org.mockito.ArgumentCaptor;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.emptyIterable;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.nullValue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

@LuceneTestCase.SuppressSysoutChecks(bugUrl = "Parameterized thread pool tests initialize infrastructure that logs during startup")
public class SecurityFilterTests extends LuceneTestCase {

    private final Settings settings;
    private final WildcardMatcher expected;

    public SecurityFilterTests(Settings settings, WildcardMatcher expected) {
        this.settings = settings;
        this.expected = expected;
    }

    @ParametersFactory
    public static Collection<Object[]> data() {
        return Arrays.asList(
            new Object[][] {
                { Settings.EMPTY, WildcardMatcher.NONE },
                {
                    Settings.builder().putList(ConfigConstants.SECURITY_COMPLIANCE_IMMUTABLE_INDICES, "immutable1", "immutable2").build(),
                    WildcardMatcher.from(ImmutableSet.of("immutable1", "immutable2")) },
                {
                    Settings.builder()
                        .putList(ConfigConstants.SECURITY_COMPLIANCE_IMMUTABLE_INDICES, "immutable1", "immutable2", "immutable2")
                        .build(),
                    WildcardMatcher.from(ImmutableSet.of("immutable1", "immutable2")) }, }
        );
    }

    @Test
    public void testImmutableIndicesWildcardMatcher() {
        final SecurityFilter filter = new SecurityFilter(
            settings,
            mock(PrivilegesConfiguration.class),
            mock(AdminDNs.class),
            mock(DlsFlsRequestValve.class),
            mock(AuditLog.class),
            mock(ThreadPool.class),
            mock(ClusterService.class),
            mock(CompatConfig.class),
            mock(XFFResolver.class),
            mock(ResourceAccessEvaluator.class)
        );
        assertThat(expected, equalTo(filter.getImmutableIndicesMatcher()));
    }

    @Test
    @SuppressWarnings("unchecked")
    public void testWlmPrincipalUsesScopedPrivilegeEvaluationIdentity() throws Exception {
        ThreadPool threadPool = new ThreadPool(Settings.builder().put("node.name", "mock").build());
        try {
            var threadContext = threadPool.getThreadContext();
            var extractor = new PrincipalExtractor(threadPool);
            var privilegesConfiguration = mock(PrivilegesConfiguration.class);
            var evaluator = mock(PrivilegesEvaluator.class);
            var evaluationContext = mock(PrivilegesEvaluationContext.class);
            var valve = mock(DlsFlsRequestValve.class);
            var request = new SearchRequest();
            var metadata = ActionRequestMetadata.<SearchRequest, SearchResponse>empty();
            var user = new User("alice|smith\\");
            ActionListener<SearchResponse> listener = mock(ActionListener.class);

            when(privilegesConfiguration.privilegesEvaluator()).thenReturn(evaluator);
            when(evaluator.createContext(user, SearchAction.NAME, request, metadata, null)).thenReturn(evaluationContext);
            when(evaluator.evaluate(evaluationContext)).thenReturn(PrivilegesEvaluatorResponse.ok());
            when(evaluationContext.getUser()).thenReturn(user);
            when(evaluationContext.getMappedRoles()).thenReturn(ImmutableSet.of("analytics,read"));
            when(valve.invoke(evaluationContext, listener)).thenReturn(true);
            threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, user);
            threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER_INFO_THREAD_CONTEXT, "outer||outer_role|");
            var filter = new SecurityFilter(
                Settings.EMPTY,
                privilegesConfiguration,
                mock(AdminDNs.class),
                valve,
                mock(AuditLog.class),
                threadPool,
                mock(ClusterService.class),
                mock(CompatConfig.class),
                mock(XFFResolver.class),
                mock(ResourceAccessEvaluator.class)
            );
            var asyncPrincipal = new CompletableFuture<Iterable<String>>();

            filter.apply(null, SearchAction.NAME, request, metadata, listener, (task, action, req, downstream) -> {
                assertThat(extractor.extract(), containsInAnyOrder("username|alice|smith\\", "role|analytics,read"));
                assertThat(
                    threadContext.<String>getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER_INFO_THREAD_CONTEXT),
                    equalTo("outer||outer_role|")
                );
                filter.apply(
                    task,
                    "indices:admin/seq_no/test",
                    req,
                    metadata,
                    downstream,
                    (nestedTask, nestedAction, nestedReq, nested) -> {
                        assertThat(extractor.extract(), emptyIterable());
                    }
                );
                threadPool.generic().execute(() -> asyncPrincipal.complete(extractor.extract()));
            });

            verifyNoMoreInteractions(listener);
            assertThat(extractor.extract(), emptyIterable());
            assertThat(asyncPrincipal.get(10, TimeUnit.SECONDS), containsInAnyOrder("username|alice|smith\\", "role|analytics,read"));
        } finally {
            ThreadPool.terminate(threadPool, 10, TimeUnit.SECONDS);
        }
    }

    @SuppressWarnings("unchecked")
    @Test
    public void testUnexepectedCausesAreNotSendToCallers() {
        // Setup
        final AuditLog auditLog = mock(AuditLog.class);
        when(auditLog.getComplianceConfig()).thenThrow(new RuntimeException("ABC!"));
        final ActionListener<ActionResponse> listener = mock(ActionListener.class);
        final ThreadPool threadPool = new ThreadPool(Settings.builder().put("node.name", "mock").build());

        try {
            final SecurityFilter filter = new SecurityFilter(
                settings,
                mock(PrivilegesConfiguration.class),
                mock(AdminDNs.class),
                mock(DlsFlsRequestValve.class),
                auditLog,
                threadPool,
                mock(ClusterService.class),
                mock(CompatConfig.class),
                mock(XFFResolver.class),
                mock(ResourceAccessEvaluator.class)
            );

            // Act
            filter.apply(null, null, null, ActionRequestMetadata.empty(), listener, null);

            // Verify
            verify(auditLog).getComplianceConfig(); // Make sure the exception was thrown

            final ArgumentCaptor<OpenSearchSecurityException> cap = ArgumentCaptor.forClass(OpenSearchSecurityException.class);
            verify(listener).onFailure(cap.capture());

            assertThat("The cause should never be included as it will leak to callers", cap.getValue().getCause(), nullValue());
            assertThat(
                "Make sure the cause exception wasn't toStringed in the method",
                cap.getValue().getMessage(),
                not(containsString("ABC!"))
            );

            verifyNoMoreInteractions(auditLog, listener);
        } finally {
            ThreadPool.terminate(threadPool, 10, TimeUnit.SECONDS);
        }
    }
}
