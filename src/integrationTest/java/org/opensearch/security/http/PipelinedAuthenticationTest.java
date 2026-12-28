/*
* Copyright OpenSearch Contributors
* SPDX-License-Identifier: Apache-2.0
*
* The OpenSearch Contributors require contributions made to
* this file be licensed under the Apache-2.0 license or a
* compatible open source license.
*
*/
package org.opensearch.security.http;

import java.net.Socket;
import java.util.List;
import java.util.function.Supplier;
import javax.net.ssl.SSLContext;

import org.apache.hc.core5.http.config.Http1Config;
import org.apache.hc.core5.http.impl.io.DefaultBHttpClientConnection;
import org.apache.hc.core5.http.io.entity.EntityUtils;
import org.apache.hc.core5.http.message.BasicClassicHttpRequest;
import org.junit.ClassRule;
import org.junit.Test;

import org.opensearch.cluster.metadata.IndexNameExpressionResolver;
import org.opensearch.cluster.node.DiscoveryNodes;
import org.opensearch.common.settings.ClusterSettings;
import org.opensearch.common.settings.IndexScopedSettings;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.settings.SettingsFilter;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.plugins.ActionPlugin;
import org.opensearch.plugins.Plugin;
import org.opensearch.rest.BytesRestResponse;
import org.opensearch.rest.RestChannel;
import org.opensearch.rest.RestController;
import org.opensearch.rest.RestHandler;
import org.opensearch.rest.RestRequest;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.support.PemKeyReader;
import org.opensearch.test.framework.TestSecurityConfig.User;
import org.opensearch.test.framework.certificate.TestKeyStores;
import org.opensearch.test.framework.cluster.ClusterManager;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.transport.client.node.NodeClient;

import static org.opensearch.test.framework.cluster.TestRestClientConfiguration.getBasicAuthHeader;
import static org.junit.Assert.assertEquals;

public class PipelinedAuthenticationTest {
    private static final User ALICE = new User("alice").password("alice-test-only");
    private static final User BOB = new User("bob").password("bob-test-only");
    private static final String WHO = "/_test/pipeline";
    @ClassRule
    public static final LocalCluster cluster = new LocalCluster.Builder().clusterManager(ClusterManager.SINGLENODE)
        .anonymousAuth(false)
        .authc(ConnectionReuseAfterRejectionTests.AUTHC_DOMAIN)
        .plugin(ProbePlugin.class)
        .users(ALICE, BOB)
        .build();

    @Test
    public void pipelinedRequestsKeepTheirOwnIdentityAndResponse() throws Exception {
        var roots = PemKeyReader.loadCertificatesFromFile(cluster.getTestCertificates().getRootCertificate());
        var tls = SSLContext.getInstance("TLS");
        tls.init(null, TestKeyStores.createTrustManagerFactory(roots).getTrustManagers(), null);
        // A single bound socket has no connection pool, retries or reconnects.
        try (
            Socket socket = tls.getSocketFactory().createSocket();
            var connection = new DefaultBHttpClientConnection(Http1Config.DEFAULT)
        ) {
            socket.connect(cluster.getHttpAddress(), 10000);
            socket.setSoTimeout(15000);
            connection.bind(socket);
            send(connection, WHO + "?hold=true", ALICE);
            send(connection, WHO, null);
            send(connection, WHO + "?release=true", BOB);
            send(connection, ConnectionReuseAfterRejectionTests.PATH_WITHOUT_HANDLER, null);
            send(connection, WHO, ALICE);
            connection.flush();
            assertEquals("alice", receive(connection, 200));
            receive(connection, 401);
            assertEquals("bob", receive(connection, 200));
            receive(connection, 400);
            assertEquals("alice", receive(connection, 200));
        }
    }

    private static void send(DefaultBHttpClientConnection connection, String path, User user) throws Exception {
        var request = new BasicClassicHttpRequest("GET", path);
        request.addHeader("Host", "localhost");
        if (user != null) {
            request.addHeader(getBasicAuthHeader(user.getName(), user.getPassword()));
        }
        connection.sendRequestHeader(request);
    }

    private static String receive(DefaultBHttpClientConnection connection, int status) throws Exception {
        try (var response = connection.receiveResponseHeader()) {
            connection.receiveResponseEntity(response);
            String body = EntityUtils.toString(response.getEntity());
            assertEquals(body, status, response.getCode());
            return body;
        }
    }

    public static class ProbePlugin extends Plugin implements ActionPlugin {
        @Override
        public List<RestHandler> getRestHandlers(
            Settings settings,
            RestController restController,
            ClusterSettings clusterSettings,
            IndexScopedSettings indexScopedSettings,
            SettingsFilter settingsFilter,
            IndexNameExpressionResolver indexNameExpressionResolver,
            Supplier<DiscoveryNodes> nodesInCluster
        ) {
            return List.of(new RestHandler() {
                private Runnable heldResponse;

                @Override
                public List<Route> routes() {
                    return List.of(new Route(RestRequest.Method.GET, WHO));
                }

                @Override
                public void handleRequest(RestRequest request, RestChannel channel, NodeClient client) {
                    org.opensearch.security.user.User user = client.threadPool()
                        .getThreadContext()
                        .getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER);
                    Runnable respond = () -> channel.sendResponse(new BytesRestResponse(RestStatus.OK, user.getName()));
                    if (request.hasParam("hold")) {
                        heldResponse = respond;
                        return;
                    }
                    // Queue Bob's response before releasing Alice's. Both must arrive in request order.
                    respond.run();
                    if (request.hasParam("release")) {
                        heldResponse.run();
                        heldResponse = null;
                    }
                }
            });
        }
    }
}
