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

import java.util.Map;
import java.util.Optional;
import java.util.Set;
import javax.net.ssl.SSLEngine;

import org.junit.Test;

import org.opensearch.http.netty4.Netty4HttpChannel;
import org.opensearch.rest.RestRequest;
import org.opensearch.security.util.FakeRestRequest;

import io.netty.handler.codec.http.DefaultHttpRequest;
import io.netty.handler.codec.http.HttpMethod;
import io.netty.handler.codec.http.HttpRequest;
import io.netty.handler.codec.http.HttpVersion;
import io.netty.handler.ssl.SslHandler;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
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

    @Test
    public void testEarlyParameterReadsAreReplayedOnceAtDispatch() {
        HttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/?token=a%2Bb&other=1");
        SecurityRequest early = SecurityRequestFactory.from(request, mock(Netty4HttpChannel.class));
        assertEquals("1", early.params().get("other"));
        assertTrue(early.getParamsToConsume().isEmpty());
        assertEquals("a+b", early.param("token"));
        assertEquals("a+b", early.param("token"));
        assertEquals(Set.of("token"), early.getParamsToConsume());

        RestRequest rest = new FakeRestRequest(Map.of(), early.params());
        early.getParamsToConsume().forEach(rest::param);
        assertEquals(Set.of("token"), Set.copyOf(rest.consumedParams()));
    }

    @Test
    public void testAggregatedParameterReadsConsumeDirectly() {
        RestRequest rest = new FakeRestRequest(Map.of(), Map.of("token", "abc", "other", "1"));
        SecurityRequest request = SecurityRequestFactory.from(rest);
        assertEquals("1", request.params().get("other"));
        assertTrue(rest.consumedParams().isEmpty());
        assertEquals("abc", request.param("token"));
        assertEquals(Set.of("token"), Set.copyOf(rest.consumedParams()));
        assertTrue(request.getParamsToConsume().isEmpty());
    }
}
