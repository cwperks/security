/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security;

import java.io.IOException;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

import org.apache.hc.core5.http.ContentType;
import org.apache.hc.core5.http.io.entity.StringEntity;
import org.junit.BeforeClass;
import org.junit.ClassRule;
import org.junit.Test;

import org.opensearch.action.ActionRequest;
import org.opensearch.action.ActionRequestValidationException;
import org.opensearch.action.ActionType;
import org.opensearch.action.search.ManagedScroll;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchTask;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.action.support.HandledTransportAction;
import org.opensearch.cluster.metadata.IndexNameExpressionResolver;
import org.opensearch.cluster.node.DiscoveryNodes;
import org.opensearch.common.inject.Inject;
import org.opensearch.common.settings.ClusterSettings;
import org.opensearch.common.settings.IndexScopedSettings;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.settings.SettingsFilter;
import org.opensearch.common.unit.TimeValue;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.action.ActionResponse;
import org.opensearch.core.common.io.stream.StreamInput;
import org.opensearch.core.common.io.stream.StreamOutput;
import org.opensearch.core.tasks.TaskId;
import org.opensearch.core.xcontent.ToXContentObject;
import org.opensearch.core.xcontent.XContentBuilder;
import org.opensearch.plugins.ActionPlugin;
import org.opensearch.plugins.Plugin;
import org.opensearch.rest.RestChannel;
import org.opensearch.rest.RestController;
import org.opensearch.rest.RestHandler;
import org.opensearch.rest.RestRequest;
import org.opensearch.rest.action.RestToXContentListener;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.tasks.CancellableTask;
import org.opensearch.tasks.Task;
import org.opensearch.test.framework.TestSecurityConfig.Role;
import org.opensearch.test.framework.TestSecurityConfig.User;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;
import org.opensearch.test.framework.testplugins.AbstractRestHandler;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.node.NodeClient;

import static org.opensearch.rest.RestRequest.Method.GET;
import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AUTHC_HTTPBASIC_INTERNAL;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class ManagedScrollTest {
    private static final String INDEX = "scan-docs";
    private static final String PATH = "_plugins/_test/scan";
    private static final String SCROLL = "indices:data/read/scroll";
    private static final String CLEAR = "indices:data/read/scroll/clear";
    private static final ActionType<ScanResponse> SCAN = new ActionType<>("cluster:admin/test/scan", ScanResponse::new);
    private static final User NO_PLUGIN_ACTION = reader("scan_index_only");
    private static final User READER = reader("scan_reader", SCAN.name());
    private static final User PAGING = reader("scan_paging", SCAN.name(), SCROLL);
    private static final User RESTRICTED = reader("scan_restricted", SCAN.name(), SCROLL, CLEAR);
    private static final User NO_READ = new User("scan_no_read").roles(
        new Role("scan_no_read").clusterPermissions(SCAN.name(), SCROLL, CLEAR)
    );

    private static User reader(String name, String... actions) {
        return new User(name).roles(
            new Role(name).clusterPermissions(actions)
                .indexPermissions("indices:data/read/search")
                .dls("{\"term\":{\"visible\":true}}")
                .fls("~secret")
                .maskedFields("email::/./::*")
                .on(INDEX)
        );
    }

    @ClassRule
    public static LocalCluster cluster = new LocalCluster.Builder().authc(AUTHC_HTTPBASIC_INTERNAL)
        .users(READER, PAGING, RESTRICTED, NO_READ, NO_PLUGIN_ACTION)
        .privilegesEvaluationType(System.getProperty("scan.evaluator", "legacy"))
        .nodeSetting("plugins.security.dls.mode", System.getProperty("scan.mode", "adaptive"))
        .plugin(ScanPlugin.class)
        .build();

    @BeforeClass
    public static void indexDocuments() {
        try (TestRestClient admin = cluster.getAdminCertRestClient()) {
            var created = admin.putJson(INDEX, """
                {"settings":{"number_of_shards":2,"number_of_replicas":0}}
                """);
            assertEquals(created.getBody(), 200, created.getStatusCode());
            for (int i = 0; i < 4; i++) {
                var result = admin.putJson(INDEX + "/_doc/" + i + "?refresh=true", """
                    {"visible":%s,"secret":"hidden","email":"abc","label":"item%d"}
                    """.formatted(i != 1, i));
                assertEquals(result.getBody(), 201, result.getStatusCode());
            }
        }
    }

    @Test
    public void restrictionsApplyAcrossPages() {
        assertRestrictedResults(READER);
        assertRestrictedResults(PAGING);
        assertRestrictedResults(RESTRICTED);
    }

    private void assertRestrictedResults(User user) {
        try (TestRestClient client = cluster.getRestClient(user)) {
            var response = client.get(PATH);
            assertEquals(response.getBody(), 200, response.getStatusCode());
            var documents = response.bodyAsJsonNode().get("documents");
            assertEquals(3, documents.size());
            for (String id : List.of("0", "2", "3")) {
                var document = documents.get(id);
                assertEquals("item" + id, document.get("label").asText());
                assertEquals("***", document.get("email").asText());
                assertFalse(document.has("secret"));
            }
            assertFalse(documents.has("1"));
        }
    }

    @Test
    public void requiresPluginAction() {
        assertDenied(NO_PLUGIN_ACTION, SCAN.name());
    }

    @Test
    public void requiresReadOnSourceIndex() {
        assertDenied(NO_READ, "indices:data/read/search");
    }

    @Test
    public void directScrollActionsStillRequirePermissions() {
        try (TestRestClient client = cluster.getRestClient(READER); TestRestClient admin = cluster.getAdminCertRestClient()) {
            var response = client.postJson(INDEX + "/_search?scroll=1m", "{\"size\":1}");
            assertEquals(response.getBody(), 200, response.getStatusCode());
            String body = "{\"scroll_id\":\"" + response.getTextFromJsonBody("/_scroll_id") + "\"}";
            try {
                assertRestrictedResults(READER);
                assertDenied(client.postJson("_search/scroll", body), SCROLL);
                assertDenied(client.delete("_search/scroll", new StringEntity(body, ContentType.APPLICATION_JSON)), CLEAR);
            } finally {
                var cleared = admin.delete("_search/scroll", new StringEntity(body, ContentType.APPLICATION_JSON));
                assertEquals(cleared.getBody(), 200, cleared.getStatusCode());
                assertTrue(cleared.getIntFromJsonBody("/num_freed") > 0);
            }
        }
    }

    private void assertDenied(User user, String action) {
        try (TestRestClient client = cluster.getRestClient(user)) {
            assertDenied(client.get(PATH), action);
        }
    }

    private void assertDenied(TestRestClient.HttpResponse response, String action) {
        assertEquals(response.getBody(), 403, response.getStatusCode());
        assertTrue(response.getBody(), response.getBody().contains("[" + action + "]"));
    }

    public static class ScanPlugin extends Plugin implements ActionPlugin {
        @Override
        public List<ActionHandler<? extends ActionRequest, ? extends ActionResponse>> getActions() {
            return List.of(new ActionHandler<>(SCAN, ScanAction.class));
        }

        @Override
        public List<RestHandler> getRestHandlers(
            Settings settings,
            RestController controller,
            ClusterSettings clusterSettings,
            IndexScopedSettings indexSettings,
            SettingsFilter settingsFilter,
            IndexNameExpressionResolver resolver,
            Supplier<DiscoveryNodes> nodes
        ) {
            return List.of(new AbstractRestHandler() {
                @Override
                public List<Route> routes() {
                    return List.of(new Route(GET, "/" + PATH));
                }

                @Override
                public String getName() {
                    return "test_scan";
                }

                @Override
                public void handleGet(RestChannel channel, RestRequest request, NodeClient client) {
                    client.execute(SCAN, new ScanRequest(), new RestToXContentListener<>(channel));
                }
            });
        }
    }

    // The outer plugin action has no indices. The child search must authorize the source independently.
    static class ScanRequest extends ActionRequest {
        ScanRequest() {}

        ScanRequest(StreamInput in) throws IOException {
            super(in);
        }

        @Override
        public ActionRequestValidationException validate() {
            return null;
        }

        @Override
        public SearchTask createTask(long id, String type, String action, TaskId parent, Map<String, String> headers) {
            return new SearchTask(id, type, action, () -> "scan", parent, headers);
        }
    }

    static class ScanResponse extends ActionResponse implements ToXContentObject {
        private final Map<String, Object> documents;

        ScanResponse(Map<String, Object> documents) {
            this.documents = documents;
        }

        ScanResponse(StreamInput in) throws IOException {
            super(in);
            documents = in.readMap();
        }

        @Override
        public void writeTo(StreamOutput out) throws IOException {
            out.writeMap(documents);
        }

        @Override
        public XContentBuilder toXContent(XContentBuilder builder, Params params) throws IOException {
            return builder.startObject().field("documents", documents).endObject();
        }
    }

    public static class ScanAction extends HandledTransportAction<ScanRequest, ScanResponse> {
        private final ManagedScroll scans;

        @Inject
        public ScanAction(TransportService transport, ActionFilters filters, ManagedScroll scans) {
            super(SCAN.name(), transport, filters, ScanRequest::new);
            this.scans = scans;
        }

        @Override
        protected void doExecute(Task task, ScanRequest request, ActionListener<ScanResponse> listener) {
            SearchRequest search = new SearchRequest(INDEX).source(new SearchSourceBuilder().size(1)).scroll(TimeValue.timeValueMinutes(1));
            Map<String, Object> documents = new HashMap<>();
            scans.scan((CancellableTask) task, search, (hits, next) -> {
                for (var hit : hits) {
                    documents.put(hit.getId(), hit.getSourceAsMap());
                }
                next.onResponse(ManagedScroll.Decision.CONTINUE);
            }, ActionListener.wrap(ignored -> listener.onResponse(new ScanResponse(documents)), listener::onFailure));
        }
    }
}
