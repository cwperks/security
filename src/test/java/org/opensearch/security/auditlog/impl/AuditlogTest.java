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

package org.opensearch.security.auditlog.impl;

import java.util.List;

import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import org.opensearch.action.admin.cluster.health.ClusterHealthRequest;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.cluster.ClusterName;
import org.opensearch.cluster.node.DiscoveryNode;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.settings.Settings;
import org.opensearch.security.auditlog.AuditLog.Origin;
import org.opensearch.security.auditlog.AuditTestUtils;
import org.opensearch.security.auditlog.config.AuditConfig;
import org.opensearch.security.auditlog.helper.RetrySink;
import org.opensearch.security.auditlog.integration.TestAuditlogImpl;
import org.opensearch.security.filter.SecurityRequestChannel;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.test.AbstractSecurityUnitTest;
import org.opensearch.security.user.User;
import org.opensearch.security.user.UserFactory;
import org.opensearch.transport.TransportRequest;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

public class AuditlogTest {

    ClusterService cs = mock(ClusterService.class);
    DiscoveryNode dn = mock(DiscoveryNode.class);

    @Before
    public void setup() {
        when(dn.getHostAddress()).thenReturn("hostaddress");
        when(dn.getId()).thenReturn("hostaddress");
        when(dn.getHostName()).thenReturn("hostaddress");
        when(cs.localNode()).thenReturn(dn);
        when(cs.getClusterName()).thenReturn(new ClusterName("cname"));
    }

    @Test
    public void testClusterHealthRequest() {
        Settings settings = Settings.builder()
            .put("plugins.security.audit.type", TestAuditlogImpl.class.getName())
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_CONFIG_DISABLED_TRANSPORT_CATEGORIES, "NONE")
            .build();
        AbstractAuditLog al = AuditTestUtils.createAuditLog(settings, null, null, AbstractSecurityUnitTest.MOCK_POOL, null, cs);
        TestAuditlogImpl.clear();
        al.logGrantedPrivileges("indices:data/read/search", new ClusterHealthRequest(), null);
        assertThat(TestAuditlogImpl.messages.size(), is(1));
    }

    @Test
    public void testTransportAuditResolvesHeaderUserOncePerEvent() throws Exception {
        Settings settings = Settings.builder()
            .put("plugins.security.audit.type", TestAuditlogImpl.class.getName())
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_CONFIG_DISABLED_TRANSPORT_CATEGORIES, "NONE")
            .build();
        UserFactory factory = mock(UserFactory.class);
        User user = new User("alice").withRequestedTenant("engineering").withSecurityRoles(List.of("analyst"));
        when(factory.fromSerializedBase64("serialized-user")).thenReturn(user);
        var pool = AbstractSecurityUnitTest.MOCK_POOL;
        var context = pool.getThreadContext();
        try (var ignored = context.stashContext(); var log = new AuditLogImpl(settings, null, null, pool, null, cs, null, factory)) {
            log.setConfig(AuditConfig.from(settings));
            TestAuditlogImpl.clear();
            context.putHeader(ConfigConstants.OPENDISTRO_SECURITY_USER_HEADER, "serialized-user");
            log.logGrantedPrivileges("indices:data/read/search", new ClusterHealthRequest(), null);
            verify(factory).fromSerializedBase64("serialized-user");
            var fields = TestAuditlogImpl.messages.get(0).getAsMap();
            assertThat(fields.get(AuditMessage.REQUEST_EFFECTIVE_USER), is("alice"));
            assertThat(fields.get(AuditMessage.REQUEST_TENANT), is("engineering"));
            assertThat(fields.get(AuditMessage.USER_ROLES), is(List.of("analyst")));

            context.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, new User("bob").withRequestedTenant("finance"));
            log.logGrantedPrivileges("indices:data/read/search", new ClusterHealthRequest(), null);
            verifyNoMoreInteractions(factory);
            var nextFields = TestAuditlogImpl.messages.get(1).getAsMap();
            assertThat(nextFields.get(AuditMessage.REQUEST_EFFECTIVE_USER), is("bob"));
            assertThat(nextFields.get(AuditMessage.REQUEST_TENANT), is("finance"));
        }
    }

    @Test
    public void testTransportEventsPreserveCategorySpecificFields() throws Exception {
        Settings settings = Settings.builder()
            .put("plugins.security.audit.type", TestAuditlogImpl.class.getName())
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_CONFIG_DISABLED_TRANSPORT_CATEGORIES, "NONE")
            .build();
        var pool = AbstractSecurityUnitTest.MOCK_POOL;
        var context = pool.getThreadContext();
        try (var ignored = context.stashContext(); var log = AuditTestUtils.createAuditLog(settings, null, null, pool, null, cs)) {
            TestAuditlogImpl.clear();
            context.putTransient(ConfigConstants.OPENDISTRO_SECURITY_ORIGIN, Origin.REST.toString());
            context.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, new User("alice").withSecurityRoles(List.of("analyst")));
            var request = new TransportRequest.Empty();
            String action = "indices:admin/create";
            log.logIndexEvent("indices:data/read/search", request, null);
            assertThat(TestAuditlogImpl.messages.size(), is(0));

            log.logIndexEvent(action, request, null);
            log.logSecurityIndexAttempt(request, action, null);
            log.logBadHeaders(request, action, null);
            log.logSSLException(request, new Exception("test transport failure"), action, null);
            assertThat(TestAuditlogImpl.messages.size(), is(4));

            var index = TestAuditlogImpl.messages.get(0).getAsMap();
            assertThat(index.get(AuditMessage.PRIVILEGE), is(action));
            Assert.assertFalse(index.containsKey(AuditMessage.TRANSPORT_ACTION));
            Assert.assertFalse(index.containsKey(AuditMessage.IS_ADMIN_DN));
            assertThat(index.get(AuditMessage.USER_ROLES), is(List.of("analyst")));

            var attempt = TestAuditlogImpl.messages.get(1).getAsMap();
            assertThat(attempt.get(AuditMessage.TRANSPORT_ACTION), is(action));
            Assert.assertFalse(attempt.containsKey(AuditMessage.PRIVILEGE));
            assertThat(attempt.get(AuditMessage.IS_ADMIN_DN), is(false));
            assertThat(attempt.get(AuditMessage.USER_ROLES), is(List.of("analyst")));

            var headers = TestAuditlogImpl.messages.get(2).getAsMap();
            assertThat(headers.get(AuditMessage.ORIGIN), is(Origin.REST));
            assertThat(headers.get(AuditMessage.TRANSPORT_ACTION), is(action));
            Assert.assertFalse(headers.containsKey(AuditMessage.IS_ADMIN_DN));
            Assert.assertFalse(headers.containsKey(AuditMessage.USER_ROLES));

            var ssl = TestAuditlogImpl.messages.get(3).getAsMap();
            assertThat(ssl.get(AuditMessage.ORIGIN), is(Origin.TRANSPORT));
            assertThat(ssl.get(AuditMessage.TRANSPORT_ACTION), is(action));
            assertThat(ssl.get(AuditMessage.IS_ADMIN_DN), is(false));
            Assert.assertTrue(ssl.get(AuditMessage.EXCEPTION).toString().contains("test transport failure"));
            Assert.assertFalse(ssl.containsKey(AuditMessage.USER_ROLES));
        }
    }

    @Test
    public void testSearchRequest() {

        SearchRequest sr = new SearchRequest();
        sr.indices("index1", "logstash*");

        Settings settings = Settings.builder()
            .put("plugins.security.audit.type", TestAuditlogImpl.class.getName())
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_CONFIG_DISABLED_TRANSPORT_CATEGORIES, "NONE")
            .build();
        AbstractAuditLog al = AuditTestUtils.createAuditLog(settings, null, null, AbstractSecurityUnitTest.MOCK_POOL, null, cs);
        TestAuditlogImpl.clear();
        al.logGrantedPrivileges("indices:data/read/search", sr, null);
        assertThat(TestAuditlogImpl.messages.size(), is(1));
    }

    @Test
    public void testSslException() {

        Settings settings = Settings.builder()
            .put("plugins.security.audit.type", TestAuditlogImpl.class.getName())
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_ENABLE_TRANSPORT, true)
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_ENABLE_REST, true)
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_RESOLVE_BULK_REQUESTS, true)
            .build();
        AbstractAuditLog al = AuditTestUtils.createAuditLog(settings, null, null, AbstractSecurityUnitTest.MOCK_POOL, null, cs);
        TestAuditlogImpl.clear();
        al.logSSLException(null, new Exception("test rest"));
        al.logSSLException(null, new Exception("test rest"), null, null);
        assertThat(TestAuditlogImpl.messages.size(), is(2));
    }

    @Test
    public void testRetry() {

        RetrySink.init();

        Settings settings = Settings.builder()
            .put("plugins.security.audit.type", RetrySink.class.getName())
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_ENABLE_TRANSPORT, true)
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_ENABLE_REST, true)
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_RESOLVE_BULK_REQUESTS, true)
            .put(ConfigConstants.SECURITY_AUDIT_RETRY_COUNT, 10)
            .put(ConfigConstants.SECURITY_AUDIT_RETRY_DELAY_MS, 500)
            .build();
        AbstractAuditLog al = AuditTestUtils.createAuditLog(settings, null, null, AbstractSecurityUnitTest.MOCK_POOL, null, cs);
        al.logSSLException(null, new Exception("test retry"));
        Assert.assertNotNull(RetrySink.getMsg());
        Assert.assertTrue(RetrySink.getMsg().toJson().contains("test retry"));
    }

    @Test
    public void testNoRetry() {

        RetrySink.init();

        Settings settings = Settings.builder()
            .put("plugins.security.audit.type", RetrySink.class.getName())
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_ENABLE_TRANSPORT, true)
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_ENABLE_REST, true)
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_RESOLVE_BULK_REQUESTS, true)
            .put(ConfigConstants.SECURITY_AUDIT_RETRY_COUNT, 0)
            .put(ConfigConstants.SECURITY_AUDIT_RETRY_DELAY_MS, 500)
            .build();
        AbstractAuditLog al = AuditTestUtils.createAuditLog(settings, null, null, AbstractSecurityUnitTest.MOCK_POOL, null, cs);
        al.logSSLException(null, new Exception("test retry"));
        Assert.assertNull(RetrySink.getMsg());
    }

    @Test
    public void testRestFilterEnabledCheck() {
        final Settings settings = Settings.builder().put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_ENABLE_REST, false).build();
        final AbstractAuditLog al = AuditTestUtils.createAuditLog(settings, null, null, AbstractSecurityUnitTest.MOCK_POOL, null, cs);
        for (AuditCategory category : AuditCategory.values()) {
            Assert.assertFalse(al.checkRestFilter(category, "user", mock(SecurityRequestChannel.class)));
        }
    }

    @Test
    public void testTransportFilterEnabledCheck() {
        final Settings settings = Settings.builder().put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_ENABLE_TRANSPORT, false).build();
        final AbstractAuditLog al = AuditTestUtils.createAuditLog(settings, null, null, AbstractSecurityUnitTest.MOCK_POOL, null, cs);
        for (AuditCategory category : AuditCategory.values()) {
            Assert.assertFalse(al.checkTransportFilter(category, "action", "user", mock(TransportRequest.class)));
        }
    }

    @Test
    public void testTransportFilterMonitorActionsCheck() {
        final Settings settings = Settings.builder()
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_ENABLE_TRANSPORT, true)
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_CONFIG_DISABLED_TRANSPORT_CATEGORIES, "NONE")
            .build();
        final AbstractAuditLog al = AuditTestUtils.createAuditLog(settings, null, null, AbstractSecurityUnitTest.MOCK_POOL, null, cs);
        for (AuditCategory category : AuditCategory.values()) {
            Assert.assertTrue(al.checkTransportFilter(category, "cluster:monitor/any", "user", mock(TransportRequest.class)));
            Assert.assertTrue(al.checkTransportFilter(category, "indices:data/any", "user", mock(TransportRequest.class)));
            Assert.assertFalse(al.checkTransportFilter(category, "internal:any", "user", mock(TransportRequest.class)));

        }
    }

    @Test
    public void testUnifiedDisabledCategoriesSuppressesTransport() {
        // Unified disables FAILED_LOGIN — verify it's suppressed at transport layer
        // Also set empty split to isolate the unified behavior
        final Settings settings = Settings.builder()
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_ENABLE_TRANSPORT, true)
            .putList("plugins.security.audit.config.disabled_categories", "FAILED_LOGIN")
            .putList("plugins.security.audit.config.disabled_transport_categories")
            .build();
        final AbstractAuditLog al = AuditTestUtils.createAuditLog(settings, null, null, AbstractSecurityUnitTest.MOCK_POOL, null, cs);

        // FAILED_LOGIN should be suppressed (in unified)
        Assert.assertFalse(al.checkTransportFilter(AuditCategory.FAILED_LOGIN, "action", "user", mock(TransportRequest.class)));
        // AUTHENTICATED should NOT be suppressed (not in unified, and split transport is empty)
        Assert.assertTrue(al.checkTransportFilter(AuditCategory.AUTHENTICATED, "action", "user", mock(TransportRequest.class)));
    }

    @Test
    public void testUnifiedDisabledCategoriesSuppressesRest() {
        // Unified disables GRANTED_PRIVILEGES — verify it's suppressed at REST layer
        // Also set empty split to isolate the unified behavior
        final Settings settings = Settings.builder()
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_ENABLE_REST, true)
            .putList("plugins.security.audit.config.disabled_categories", "GRANTED_PRIVILEGES")
            .putList("plugins.security.audit.config.disabled_rest_categories")
            .build();
        final AbstractAuditLog al = AuditTestUtils.createAuditLog(settings, null, null, AbstractSecurityUnitTest.MOCK_POOL, null, cs);

        // GRANTED_PRIVILEGES should be suppressed (in unified)
        Assert.assertFalse(al.checkRestFilter(AuditCategory.GRANTED_PRIVILEGES, "user", mock(SecurityRequestChannel.class)));
        // FAILED_LOGIN should NOT be suppressed (not in unified, and split rest is empty)
        Assert.assertTrue(al.checkRestFilter(AuditCategory.FAILED_LOGIN, "user", mock(SecurityRequestChannel.class)));
    }

    @Test
    public void testUnifiedAndSplitWorkInTandem() {
        // Unified has MISSING_PRIVILEGES disabled
        // Split has AUTHENTICATED (rest) and FAILED_LOGIN (transport) disabled
        // Both should apply (union) — all three categories should be suppressed on their respective layers
        final Settings settings = Settings.builder()
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_ENABLE_TRANSPORT, true)
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_ENABLE_REST, true)
            .putList("plugins.security.audit.config.disabled_categories", "MISSING_PRIVILEGES")
            .putList("plugins.security.audit.config.disabled_rest_categories", "AUTHENTICATED")
            .putList("plugins.security.audit.config.disabled_transport_categories", "FAILED_LOGIN")
            .build();
        final AbstractAuditLog al = AuditTestUtils.createAuditLog(settings, null, null, AbstractSecurityUnitTest.MOCK_POOL, null, cs);

        // MISSING_PRIVILEGES suppressed on both layers (in unified)
        Assert.assertFalse(al.checkTransportFilter(AuditCategory.MISSING_PRIVILEGES, "action", "user", mock(TransportRequest.class)));
        Assert.assertFalse(al.checkRestFilter(AuditCategory.MISSING_PRIVILEGES, "user", mock(SecurityRequestChannel.class)));

        // AUTHENTICATED suppressed on REST (in split rest), but NOT on transport
        Assert.assertFalse(al.checkRestFilter(AuditCategory.AUTHENTICATED, "user", mock(SecurityRequestChannel.class)));
        Assert.assertTrue(al.checkTransportFilter(AuditCategory.AUTHENTICATED, "action", "user", mock(TransportRequest.class)));

        // FAILED_LOGIN suppressed on transport (in split transport), but NOT on REST
        Assert.assertFalse(al.checkTransportFilter(AuditCategory.FAILED_LOGIN, "action", "user", mock(TransportRequest.class)));
        Assert.assertTrue(al.checkRestFilter(AuditCategory.FAILED_LOGIN, "user", mock(SecurityRequestChannel.class)));
    }

    @Test
    public void testInvalidCategoryNameThrowsException() {
        // Invalid category name should throw IllegalArgumentException during parse
        final Settings settings = Settings.builder().putList("plugins.security.audit.config.disabled_categories", "BOGUS_CATEGORY").build();
        try {
            AuditConfig.Filter.from(settings);
            Assert.fail("Expected IllegalArgumentException for invalid category");
        } catch (IllegalArgumentException e) {
            // expected
        }
    }
}
