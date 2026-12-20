/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file to be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.configuration;

import java.util.List;
import java.util.Set;

import org.apache.lucene.document.Field;
import org.apache.lucene.document.StringField;
import org.apache.lucene.index.DirectoryReader;
import org.apache.lucene.index.IndexWriter;
import org.apache.lucene.index.IndexWriterConfig;
import org.apache.lucene.index.NoMergePolicy;
import org.apache.lucene.index.Term;
import org.apache.lucene.search.IndexSearcher;
import org.apache.lucene.search.MatchAllDocsQuery;
import org.apache.lucene.search.Query;
import org.apache.lucene.search.TermQuery;
import org.apache.lucene.store.ByteBuffersDirectory;
import org.junit.Test;

import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.security.privileges.dlsfls.FieldMasking;
import org.opensearch.security.privileges.dlsfls.FieldPrivileges;
import org.opensearch.security.support.ConfigConstants;

import static org.junit.Assert.assertEquals;

public class DlsReaderCountTest {
    @Test
    public void matchAllCountsOnlyLiveDocumentsVisibleToTheReader() throws Exception {
        try (
            var dir = new ByteBuffersDirectory();
            var writer = new IndexWriter(dir, new IndexWriterConfig().setMergePolicy(NoMergePolicy.INSTANCE))
        ) {
            addDocument(writer, "alice", "1");
            addDocument(writer, "bob", "2");
            writer.commit();
            addDocument(writer, "alice", "3");
            addDocument(writer, "bob", "4");
            writer.deleteDocuments(new Term("id", "1"));

            assertCount(writer, new TermQuery(new Term("owner", "alice")), 1);
            assertCount(writer, new TermQuery(new Term("owner", "nobody")), 0);
            assertCount(writer, new MatchAllDocsQuery(), 3);
            assertCount(writer, null, 3);
        }
    }

    private static void addDocument(IndexWriter writer, String owner, String id) throws Exception {
        writer.addDocument(List.of(new StringField("owner", owner, Field.Store.NO), new StringField("id", id, Field.Store.NO)));
    }

    private static void assertCount(IndexWriter writer, Query policy, int expected) throws Exception {
        var context = new ThreadContext(Settings.EMPTY);
        // GET applies the policy in the reader, leaving the search query unrestricted.
        context.putTransient(ConfigConstants.OPENDISTRO_SECURITY_ACTION_NAME, "indices:data/read/get");
        try (
            var reader = new DlsFlsFilterLeafReader.DlsFlsDirectoryReader(
                DirectoryReader.open(writer),
                FieldPrivileges.FlsRule.ALLOW_ALL,
                policy,
                null,
                context,
                null,
                null,
                FieldMasking.FieldMaskingRule.ALLOW_ALL,
                null,
                Set.of()
            )
        ) {
            var searcher = new IndexSearcher(reader);
            var query = new MatchAllDocsQuery();
            assertEquals(4, reader.maxDoc());
            assertEquals(expected, searcher.search(query, 4).scoreDocs.length);
            assertEquals(expected, searcher.count(query));
            assertEquals(expected, reader.numDocs());
        }
    }
}
