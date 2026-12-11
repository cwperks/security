/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.privileges;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.function.Supplier;

import org.junit.ClassRule;
import org.junit.Test;

import org.opensearch.action.ActionRequest;
import org.opensearch.action.ActionType;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.action.support.HandledTransportAction;
import org.opensearch.cluster.metadata.IndexNameExpressionResolver;
import org.opensearch.cluster.node.DiscoveryNodes;
import org.opensearch.common.inject.Inject;
import org.opensearch.common.settings.ClusterSettings;
import org.opensearch.common.settings.IndexScopedSettings;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.settings.SettingsFilter;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.action.ActionResponse;
import org.opensearch.plugins.ActionPlugin;
import org.opensearch.plugins.Plugin;
import org.opensearch.rest.BaseRestHandler;
import org.opensearch.rest.RestController;
import org.opensearch.rest.RestHandler;
import org.opensearch.rest.RestRequest;
import org.opensearch.rest.action.RestStatusToXContentListener;
import org.opensearch.tasks.Task;
import org.opensearch.test.framework.TestSecurityConfig.Role;
import org.opensearch.test.framework.TestSecurityConfig.User;
import org.opensearch.test.framework.cluster.ClusterManager;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;
import org.opensearch.test.framework.testplugins.dummy.dummyaction.DummyRequest;
import org.opensearch.test.framework.testplugins.dummy.dummyaction.DummyResponse;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.node.NodeClient;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.hasItems;
import static org.hamcrest.Matchers.not;
import static org.opensearch.rest.RestRequest.Method.GET;
import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AUTHC_HTTPBASIC_INTERNAL;

public class ActionAliasIntegrationTest {
    private static final String ACTION_PATH = "_plugins/_action_alias_test";
    private static final String NAMESPACE = "alias_test";
    private static final String CANONICAL = NAMESPACE + ":get";
    private static final String LEGACY = "cluster:monitor/action_alias_test/get";
    private static final ActionType<DummyResponse> ACTION = new ActionType<>(CANONICAL, DummyResponse::new, Set.of(LEGACY));
    private static final ActionType<DummyResponse> LEGACY_ACTION = new ActionType<>(LEGACY, DummyResponse::new);

    private static final User LEGACY_READER = new User("legacy-reader").roles(new Role("legacy-reader").clusterPermissions(LEGACY));
    private static final User CANONICAL_READER = new User("canonical-reader").roles(
        new Role("canonical-reader").clusterPermissions(CANONICAL)
    );
    private static final User UNRELATED_READER = new User("unrelated-reader").roles(
        new Role("unrelated-reader").clusterPermissions("cluster:monitor/health")
    );

    @ClassRule
    public static final LocalCluster cluster = new LocalCluster.Builder().clusterManager(ClusterManager.SINGLENODE)
        .authc(AUTHC_HTTPBASIC_INTERNAL)
        .users(LEGACY_READER, CANONICAL_READER, UNRELATED_READER)
        .privilegesEvaluationType("v4")
        .plugin(AliasTestPlugin.class)
        .build();

    @Test
    public void eitherNameCanAuthorizeBothRoutes() {
        for (User user : List.of(LEGACY_READER, CANONICAL_READER)) {
            try (TestRestClient client = cluster.getRestClient(user)) {
                client.get(ACTION_PATH + "/canonical").assertStatusCode(200);
                client.get(ACTION_PATH + "/legacy").assertStatusCode(200);
            }
        }
    }

    @Test
    public void unrelatedPermissionCannotAuthorizeEitherRoute() {
        try (TestRestClient client = cluster.getRestClient(UNRELATED_READER)) {
            client.get(ACTION_PATH + "/canonical").assertStatusCode(403);
            client.get(ACTION_PATH + "/legacy").assertStatusCode(403);
        }
    }

    @Test
    public void permissionsApiListsBothNamesAsClusterPermissions() throws Exception {
        try (TestRestClient client = cluster.getAdminCertRestClient()) {
            var response = client.get("_plugins/_security/api/permissions");
            response.assertStatusCode(200);
            var body = response.bodyAsJsonNode();
            List<String> clusterPermissions = new ArrayList<>();
            List<String> indexPermissions = new ArrayList<>();
            body.get("cluster_permissions").forEach(name -> clusterPermissions.add(name.asString()));
            body.get("index_permissions").forEach(name -> indexPermissions.add(name.asString()));
            assertThat(clusterPermissions, hasItems(CANONICAL, LEGACY));
            assertThat(indexPermissions, not(hasItem(CANONICAL)));
            assertThat(indexPermissions, not(hasItem(LEGACY)));
        }
    }

    public static class AliasTestPlugin extends Plugin implements ActionPlugin {
        @Override
        public Set<String> getTransportActionNamespaces() {
            return Set.of(NAMESPACE);
        }

        @Override
        public List<ActionHandler<? extends ActionRequest, ? extends ActionResponse>> getActions() {
            return List.of(new ActionHandler<>(ACTION, AliasAction.class));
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
            return List.of(new BaseRestHandler() {
                @Override
                public String getName() {
                    return "test_action_aliases";
                }

                @Override
                public List<Route> routes() {
                    return List.of(new Route(GET, "/" + ACTION_PATH + "/{name}"));
                }

                @Override
                protected RestChannelConsumer prepareRequest(RestRequest request, NodeClient client) {
                    ActionType<DummyResponse> action = switch (request.param("name")) {
                        case "legacy" -> LEGACY_ACTION;
                        case "canonical" -> ACTION;
                        default -> throw new IllegalArgumentException("Unknown test route");
                    };
                    return channel -> client.execute(action, new DummyRequest("alias test"), new RestStatusToXContentListener<>(channel));
                }
            });
        }
    }

    public static class AliasAction extends HandledTransportAction<DummyRequest, DummyResponse> {
        @Inject
        public AliasAction(TransportService transportService, ActionFilters actionFilters) {
            super(ACTION, transportService, actionFilters, DummyRequest::new);
        }

        @Override
        protected void doExecute(Task task, DummyRequest request, ActionListener<DummyResponse> listener) {
            listener.onResponse(new DummyResponse("alias test"));
        }
    }
}
