/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security;

import java.util.List;

import org.apache.hc.core5.http.message.BasicHeader;
import org.junit.ClassRule;
import org.junit.Rule;
import org.junit.Test;

import org.opensearch.security.auditlog.impl.AuditCategory;
import org.opensearch.security.auditlog.impl.AuditMessage;
import org.opensearch.test.framework.AuditConfiguration;
import org.opensearch.test.framework.AuditFilters;
import org.opensearch.test.framework.TestSecurityConfig.Role;
import org.opensearch.test.framework.TestSecurityConfig.User;
import org.opensearch.test.framework.audit.AuditLogsRule;
import org.opensearch.test.framework.cluster.LocalCluster;

import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AUTHC_HTTPBASIC_INTERNAL;
import static org.opensearch.test.framework.TestSecurityConfig.User.USER_ADMIN;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;

public class TaskCompletionAuditTest {
    private static final String SEARCH = "indices:data/read/search";
    private static final User READER = new User("reader").roles(new Role("reader_role").indexPermissions("read").on("audit-test"));

    @ClassRule
    public static final LocalCluster cluster = new LocalCluster.Builder().anonymousAuth(false)
        .authc(AUTHC_HTTPBASIC_INTERNAL)
        .users(USER_ADMIN, READER)
        .audit(new AuditConfiguration(true).filters(new AuditFilters().enabledTransport(true).taskCompletion(SEARCH)))
        .build();

    @Rule
    public AuditLogsRule logs = new AuditLogsRule();

    @Test
    public void recordsOnlySelectedActionsWithTheirOriginalCaller() throws Exception {
        try (var admin = cluster.getRestClient(USER_ADMIN); var reader = cluster.getRestClient(READER)) {
            admin.putJson("audit-test/_doc/1?refresh=true", "{\"field\":\"value\"}");
            assertEquals(200, reader.get("audit-test/_search", new BasicHeader("X-Request-Id", "reader-search")).getStatusCode());
            assertEquals(404, admin.get("absent-index/_search", new BasicHeader("X-Request-Id", "admin-search")).getStatusCode());
        }
        logs.waitForAuditLogs();
        List<AuditMessage> events = logs.getCurrentTestAuditMessages()
            .stream()
            .filter(m -> m.getCategory() == AuditCategory.TASK_COMPLETED)
            .toList();
        assertEquals(2, events.size());
        assertEvent(events, "reader-search", "reader", "SUCCESS");
        assertEvent(events, "admin-search", "admin", "FAILURE");
    }

    private static void assertEvent(List<AuditMessage> events, String id, String user, String outcome) {
        var fields = events.stream()
            .map(AuditMessage::getAsMap)
            .filter(m -> id.equals(m.get(AuditMessage.REQUEST_ID)))
            .findFirst()
            .orElseThrow();
        assertEquals(user, fields.get(AuditMessage.REQUEST_EFFECTIVE_USER));
        assertEquals(SEARCH, fields.get(AuditMessage.TRANSPORT_ACTION));
        assertEquals(outcome, fields.get(AuditMessage.TASK_OUTCOME));
        assertNotNull(fields.get(AuditMessage.TASK_ID));
        assertNotNull(fields.get(AuditMessage.TASK_DURATION_MS));
    }
}
