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
import org.apache.lucene.search.TermQuery;
import org.apache.lucene.store.ByteBuffersDirectory;
import org.junit.Test;

import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.security.privileges.dlsfls.FieldMasking;
import org.opensearch.security.privileges.dlsfls.FieldPrivileges;
import org.opensearch.security.support.ConfigConstants;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.junit.Assert.assertThrows;

public class DlsFlsFilterLeafReaderTest {

    private static final String SEARCH_ACTION = "indices:data/read/search[phase/query]";

    @Test
    public void liveDocsRequireBothAPolicyMatchAndALiveDocument() throws Exception {
        try (
            var directory = new ByteBuffersDirectory();
            var writer = new IndexWriter(directory, new IndexWriterConfig().setMergePolicy(NoMergePolicy.INSTANCE))
        ) {
            writer.addDocument(List.of(new StringField("owner", "alice", Field.Store.NO)));
            writer.addDocument(
                List.of(new StringField("owner", "alice", Field.Store.NO), new StringField("id", "deleted", Field.Store.NO))
            );
            writer.addDocument(List.of(new StringField("owner", "bob", Field.Store.NO)));
            writer.commit();
            writer.deleteDocuments(new Term("id", "deleted"));

            try (var reader = DirectoryReader.open(writer)) {
                var leaf = reader.leaves().get(0).reader();
                assertThat(leaf.numDeletedDocs(), is(1));
                var context = new ThreadContext(Settings.EMPTY);
                context.putTransient(ConfigConstants.OPENDISTRO_SECURITY_ACTION_NAME, "indices:data/read/get");
                leaf.incRef();
                try (
                    var filtered = new DlsFlsFilterLeafReader(
                        leaf,
                        FieldPrivileges.FlsRule.ALLOW_ALL,
                        new TermQuery(new Term("owner", "alice")),
                        null,
                        context,
                        null,
                        null,
                        FieldMasking.FieldMaskingRule.ALLOW_ALL,
                        null,
                        Set.of()
                    )
                ) {
                    assertThat(filtered.getLiveDocs().get(0), is(true));
                    assertThat(filtered.getLiveDocs().get(1), is(false));
                    assertThat(filtered.getLiveDocs().get(2), is(false));
                }
            }
        }
    }

    @Test
    public void identifiesHybridQueryDlsCompletionState() {
        ThreadContext unmarkedContext = new ThreadContext(Settings.EMPTY);
        ThreadContext filterLevelContext = new ThreadContext(Settings.EMPTY);
        filterLevelContext.putHeader(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE, "true");
        ThreadContext hybridContext = new ThreadContext(Settings.EMPTY);
        hybridContext.putHeader(ConfigConstants.OPENDISTRO_SECURITY_DLS_QUERY_FILTER_APPLIED, "true");

        assertThat(DlsFlsFilterLeafReader.isDlsQueryFilterApplied(unmarkedContext), is(false));
        assertThat(DlsFlsFilterLeafReader.isDlsQueryFilterApplied(filterLevelContext), is(false));
        assertThat(DlsFlsFilterLeafReader.isDlsQueryFilterApplied(hybridContext), is(true));
    }

    @Test
    public void appliesDlsToReaderWhenHybridQueryFilterWasApplied() {
        assertThat(DlsFlsFilterLeafReader.shouldApplyDlsToReader(false, false, true, SEARCH_ACTION), is(true));
    }

    @Test
    public void doesNotApplyDlsToReaderForRegularSearch() {
        assertThat(DlsFlsFilterLeafReader.shouldApplyDlsToReader(false, false, false, SEARCH_ACTION), is(false));
    }

    @Test
    public void appliesDlsToReaderForSuggestAndParentChildSearches() {
        assertThat(DlsFlsFilterLeafReader.shouldApplyDlsToReader(true, false, false, SEARCH_ACTION), is(true));
        assertThat(DlsFlsFilterLeafReader.shouldApplyDlsToReader(false, true, false, SEARCH_ACTION), is(true));
    }

    @Test
    public void appliesDlsToReaderForNonSearchActions() {
        assertThat(DlsFlsFilterLeafReader.shouldApplyDlsToReader(false, false, false, "indices:data/read/get"), is(true));
    }

    @Test
    public void rejectsMissingActionWhenReaderDlsIsNotOtherwiseRequired() {
        assertThrows(AssertionError.class, () -> DlsFlsFilterLeafReader.shouldApplyDlsToReader(false, false, false, null));
    }
}
