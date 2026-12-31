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

import java.util.Optional;
import javax.net.ssl.SSLEngine;

import org.junit.Test;

import org.opensearch.http.netty4.Netty4HttpChannel;
import org.opensearch.rest.RestRequest;

import io.netty.handler.codec.http.HttpRequest;
import io.netty.handler.ssl.SslHandler;

import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

public class SecurityRequestAdapterTests {

    @Test
    public void testSslEngineBeforeAndAfterAggregation() {
        Netty4HttpChannel channel = mock(Netty4HttpChannel.class);
        RestRequest restRequest = mock(RestRequest.class);
        when(restRequest.getHttpChannel()).thenReturn(channel);
        SecurityRequest early = SecurityRequestFactory.from(mock(HttpRequest.class), channel);
        SecurityRequest aggregated = SecurityRequestFactory.from(restRequest);

        assertNull(early.getSSLEngine());
        assertNull(aggregated.getSSLEngine());

        SSLEngine fallback = mock(SSLEngine.class);
        when(channel.get("ssl_engine", SSLEngine.class)).thenReturn(Optional.of(fallback));
        assertSame(fallback, early.getSSLEngine());
        assertSame(fallback, aggregated.getSSLEngine());

        SslHandler handler = mock(SslHandler.class);
        SSLEngine engine = mock(SSLEngine.class);
        when(handler.engine()).thenReturn(engine);
        when(channel.get("ssl_http", SslHandler.class)).thenReturn(Optional.of(handler));
        assertSame(engine, early.getSSLEngine());
        assertSame(engine, aggregated.getSSLEngine());
    }
}
