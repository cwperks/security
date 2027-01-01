/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security;

import java.util.List;
import java.util.Map;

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
import static org.opensearch.test.framework.cluster.TestRestClient.json;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;

public class TaskCompletionAuditTest {
    private static final String SEARCH = "indices:data/read/search";
    private static final String MSEARCH = "indices:data/read/msearch";
    private static final String SCROLL = "indices:data/read/scroll";
    private static final String CLEAR_SCROLL = "indices:data/read/scroll/clear";
    private static final User READER = new User("reader").roles(new Role("reader_role").indexPermissions("read").on("audit-test"));

    @ClassRule
    public static final LocalCluster cluster = new LocalCluster.Builder().anonymousAuth(false)
        .authc(AUTHC_HTTPBASIC_INTERNAL)
        .users(USER_ADMIN, READER)
        .audit(
            new AuditConfiguration(true).filters(
                new AuditFilters().enabledTransport(true).taskCompletion(SEARCH, MSEARCH, SCROLL, CLEAR_SCROLL)
            )
        )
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
        var events = completions(2);
        assertEvent(events, "reader-search", "reader", SEARCH, "SUCCESS");
        assertEvent(events, "admin-search", "admin", SEARCH, "FAILURE");
    }

    @Test
    public void multiSearchCanSucceedWithAFailedChild() throws Exception {
        try (var admin = cluster.getRestClient(USER_ADMIN)) {
            admin.putJson("audit-multi/_doc/1?refresh=true", "{}");
            var result = admin.postJson("_msearch", """
                {"index":"audit-multi"}
                {}
                {"index":"missing-multi"}
                {}
                """, new BasicHeader("X-Request-Id", "multi"));
            assertEquals(result.getBody(), 200, result.getStatusCode());
            assertEquals(200, result.getIntFromJsonBody("/responses/0/status"));
            assertEquals(404, result.getIntFromJsonBody("/responses/1/status"));
        }
        var events = completions(3);
        var parent = assertEvent(events, "multi", "admin", MSEARCH, "SUCCESS");
        var success = assertEvent(events, "multi", "admin", SEARCH, "SUCCESS");
        var failure = assertEvent(events, "multi", "admin", SEARCH, "FAILURE");
        assertEquals(parent.get(AuditMessage.TASK_ID), success.get(AuditMessage.TASK_PARENT_ID));
        assertEquals(parent.get(AuditMessage.TASK_ID), failure.get(AuditMessage.TASK_PARENT_ID));
    }

    @Test
    public void scrollUsesSeparateTasksForSearchPageAndCleanup() throws Exception {
        try (var admin = cluster.getRestClient(USER_ADMIN)) {
            admin.putJson("audit-scroll/_doc/1", "{}");
            admin.putJson("audit-scroll/_doc/2?refresh=true", "{}");
            var first = admin.get("audit-scroll/_search?scroll=1m&size=1", new BasicHeader("X-Request-Id", "start"));
            assertEquals(200, first.getStatusCode());
            String id = first.getTextFromJsonBody("/_scroll_id");
            try {
                var page = admin.post("_search/scroll", json("scroll", "1m", "scroll_id", id), new BasicHeader("X-Request-Id", "page"));
                assertEquals(page.getBody(), 200, page.getStatusCode());
                assertEquals(1, page.bodyAsJsonNode().get("hits").get("hits").size());
                id = page.getTextFromJsonBody("/_scroll_id");
            } finally {
                assertEquals(
                    200,
                    admin.delete("_search/scroll", json("scroll_id", id), new BasicHeader("X-Request-Id", "clear")).getStatusCode()
                );
            }
        }
        var events = completions(3);
        assertEvent(events, "start", "admin", SEARCH, "SUCCESS");
        assertEvent(events, "page", "admin", SCROLL, "SUCCESS");
        assertEvent(events, "clear", "admin", CLEAR_SCROLL, "SUCCESS");
    }

    private List<Map<String, Object>> completions(int count) {
        logs.assertExactly(count, m -> m.getCategory() == AuditCategory.TASK_COMPLETED);
        var events = logs.getCurrentTestAuditMessages()
            .stream()
            .filter(m -> m.getCategory() == AuditCategory.TASK_COMPLETED)
            .map(AuditMessage::getAsMap)
            .toList();
        assertEquals(count, events.stream().map(m -> m.get(AuditMessage.TASK_ID)).distinct().count());
        return events;
    }

    private static Map<String, Object> assertEvent(
        List<Map<String, Object>> events,
        String id,
        String user,
        String action,
        String outcome
    ) {
        var fields = events.stream()
            .filter(m -> id.equals(m.get(AuditMessage.REQUEST_ID)))
            .filter(m -> action.equals(m.get(AuditMessage.TRANSPORT_ACTION)))
            .filter(m -> outcome.equals(m.get(AuditMessage.TASK_OUTCOME)))
            .findFirst()
            .orElseThrow(() -> new AssertionError("Missing " + action + " " + outcome + " for " + id + " in " + events));
        assertEquals(user, fields.get(AuditMessage.REQUEST_EFFECTIVE_USER));
        assertNotNull(fields.get(AuditMessage.TASK_ID));
        assertNotNull(fields.get(AuditMessage.TASK_DURATION_MS));
        return fields;
    }
}
