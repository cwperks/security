/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package org.opensearch.security.configuration;

import java.io.IOException;
import java.util.concurrent.TimeUnit;

import com.google.common.cache.Cache;
import com.google.common.cache.CacheBuilder;
import org.apache.lucene.index.IndexReader;
import org.apache.lucene.util.FixedBitSet;
import org.apache.lucene.util.IOSupplier;

import org.opensearch.index.mapper.FieldNamesFieldMapper;

/** Node-local cache of exact field totals. Every request still evaluates its own DLS policy. */
public final class VisibleFieldStatsCache {
    private static final int MAX_BYTES = 16 * 1024 * 1024;
    private static final int ENTRY_OVERHEAD = 256;

    // Reader keys change on deletes as well as merges. The key retains no reader or request.
    // FixedBitSet compares every word, so even policies with identical hit counts may differ.
    private record Key(IndexReader.CacheKey reader, String field, FixedBitSet visible) {
        int weight() {
            return Math.toIntExact(ENTRY_OVERHEAD + 2L * field.length() + visible.ramBytesUsed());
        }
    }

    private final Cache<Key, VisibleTerms.Stats> entries = CacheBuilder.newBuilder()
        .maximumWeight(MAX_BYTES)
        .weigher((Key key, VisibleTerms.Stats value) -> key.weight())
        .expireAfterAccess(5, TimeUnit.MINUTES)
        .build();

    VisibleTerms.Stats get(IndexReader.CacheHelper reader, String field, FixedBitSet visible, IOSupplier<VisibleTerms.Stats> scan)
        throws IOException {
        // FLS filters individual terms in _field_names, even for identical live documents.
        if (reader == null || FieldNamesFieldMapper.NAME.equals(field)) {
            return scan.get();
        }
        Key key = new Key(reader.getKey(), field, visible);
        if (key.weight() > MAX_BYTES) return scan.get();
        VisibleTerms.Stats cached = entries.getIfPresent(key);
        if (cached != null) return cached;

        // Do not block other searches on a request's I/O or cache its failures.
        VisibleTerms.Stats stats = scan.get();
        entries.put(new Key(key.reader(), field, visible.clone()), stats);
        return stats;
    }
}
