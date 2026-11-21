const fs = require("fs");
const path = require("path");
const { PDFLoader } = require("@langchain/community/document_loaders/fs/pdf");
const { RecursiveCharacterTextSplitter } = require("@langchain/textsplitters");
const { HNSWLib } = require("@langchain/community/vectorstores/hnswlib");
const { BM25Retriever } = require("@langchain/community/retrievers/bm25");
const { GeminiEmbeddings } = require("./geminiEmbeddings");
const { GoogleGenerativeAIEmbeddings } = require("@langchain/google-genai");
const { Document } = require("@langchain/core/documents");
const { DynamicStructuredTool } = require("@langchain/core/tools");
const { z } = require("zod");

const DOCS_DIR = path.join(__dirname, "docs");
const VECTOR_STORE_DIR = path.join(__dirname, "fortios_vector_store");
const CHUNKS_FILE = path.join(VECTOR_STORE_DIR, "chunks.json");

const MAX_CHUNK_CHARS = 2500;
const MAX_TOTAL_CHARS = 4000;

// Reciprocal rank fusion: merges dense + BM25 rankings without needing comparable scores
function rrf(lists, k = 60) {
    const scores = new Map();
    const docs = new Map();
    for (const list of lists) {
        list.forEach((doc, rank) => {
            const key = doc.pageContent;
            docs.set(key, doc);
            scores.set(key, (scores.get(key) || 0) + 1 / (k + rank + 1));
        });
    }
    return [...scores.entries()]
        .sort((a, b) => b[1] - a[1])
        .map(([key]) => docs.get(key));
}

// Tag each chunk with the CLI path it documents and prepend it, so both
// embeddings and BM25 see "config firewall addrgrp" in the chunk text
function enrichChunk(doc) {
    const m = doc.pageContent.match(/config\s+([a-z0-9-]+(?:\s+[a-z0-9-]+)?)/i);
    const configPath = m ? m[1].toLowerCase() : "unknown";
    const page = doc.metadata?.loc?.pageNumber ?? "?";
    doc.metadata = { ...doc.metadata, configPath };
    doc.pageContent = `[${doc.metadata.sourceFile} p.${page} | ${configPath}]\n${doc.pageContent}`;
    return doc;
}

const looksLikeToc = (t) => {
    const lines = t.split("\n").slice(1).map(l => l.trim()).filter(Boolean);   // skip the [file p.N | path] header
    const tocLines = lines.filter(l => !/\s/.test(l) && /\d{2,4}$/.test(l)).length;
    return lines.length > 5 && tocLines / lines.length > 0.6;
};

const EMB_DIM = 3072;
const SLICE = 10;
const sleep = (ms) => new Promise(r => setTimeout(r, ms));


async function initializeRAGTool() {
      const embeddings = new GeminiEmbeddings({
      apiKey: process.env.GOOGLE_API_KEY,
      cacheFile: path.join(__dirname, "embedding_cache.jsonl")
  });

    let vectorStore;
    let chunks;

    if (fs.existsSync(VECTOR_STORE_DIR) && fs.existsSync(CHUNKS_FILE)) {
        console.log("⚡ Loading cached vector store from disk...");
        vectorStore = await HNSWLib.load(VECTOR_STORE_DIR, embeddings);
        chunks = JSON.parse(fs.readFileSync(CHUNKS_FILE, "utf8")).map(d => new Document(d));
    } else {
          if (process.env.NO_REBUILD === "1") {
            throw new Error("fortios_vector_store/ is missing or incomplete and NO_REBUILD=1, so refusing to rebuild. Copy the finished folder here.");
        }
        console.log("🔨 Indexing all PDFs in ./docs (one-time build)...");
        if (!fs.existsSync(DOCS_DIR)) {
            fs.mkdirSync(DOCS_DIR, { recursive: true });
            throw new Error(`Place your PDFs inside '${DOCS_DIR}' and run again.`);
        }
        const files = fs.readdirSync(DOCS_DIR).filter(f => f.toLowerCase().endsWith(".pdf"));
        if (files.length === 0) throw new Error(`No PDFs found in '${DOCS_DIR}'.`);

        let allDocs = [];
        for (const file of files) {
            console.log(`> Loading: ${file}`);
            const pages = await new PDFLoader(path.join(DOCS_DIR, file)).load();
            pages.forEach(d => (d.metadata = { ...d.metadata, sourceFile: file }));
            allDocs = allDocs.concat(pages);
        }

        const splitter = new RecursiveCharacterTextSplitter({
            chunkSize: 2000,
            chunkOverlap: 300,
            keepSeparator: true,
            // prefer breaking at CLI section boundaries before generic ones
            separators: ["\nconfig ", "\n\n", "\n", " ", ""]
        });
        chunks = (await splitter.splitDocuments(allDocs)).map(enrichChunk);

        const before = chunks.length;
        chunks = chunks.filter(d => !looksLikeToc(d.pageContent));
        console.log(`Filtered ${before - chunks.length} TOC-style chunks; ${chunks.length} remain`);

        console.log(`Embedding ${chunks.length} chunks...`);
        vectorStore = await HNSWLib.fromDocuments(chunks, embeddings);
        await vectorStore.save(VECTOR_STORE_DIR);
        fs.writeFileSync(CHUNKS_FILE, JSON.stringify(chunks));
        console.log("💾 Index cached to disk.");
    }

    const probe = await vectorStore.similaritySearch("config firewall address", 1);
    if (!probe.length) throw new Error("RAG self-test failed: retrieval returned nothing");

    const bm25 = BM25Retriever.fromDocuments(chunks, { k: 8 });

    async function hybridSearch(query, topK = 2) {
        const [dense, sparse] = await Promise.all([
            vectorStore.similaritySearch(query, 8),
            bm25.invoke(query)
        ]);
        return rrf([dense, sparse]).slice(0, topK);
    }


    return new DynamicStructuredTool({
        name: "fortios_documentation_search",
        description:
            "Searches the FortiOS CLI reference. ONLY use this if you do not know the exact syntax for a specific configuration. " +
            "Pass ONE highly specific query per object type you need help with (e.g., 'config firewall policy').",
        schema: z.object({
            queries: z.array(z.string()).min(1).max(6)
                .describe("Separate targeted queries, one per FortiOS object type.")
        }),
        func: async ({ queries }) => {
            const seen = new Set();
            let total = 0;
            const sections = [];

            for (const q of queries) {
                console.log(`[RAG] "${q}"`);
                const results = await hybridSearch(q);
                const parts = [];
                for (const doc of results) {
                    if (seen.has(doc.pageContent)) continue;
                    seen.add(doc.pageContent);
                    const text = doc.pageContent.slice(0, MAX_CHUNK_CHARS);
                    if (total + text.length > MAX_TOTAL_CHARS) break;
                    total += text.length;
                    parts.push(text);
                }
                sections.push(`### Results for: ${q}\n${parts.join("\n\n---\n\n")}`);
            }
            return sections.join("\n\n");
        }
    });
}

module.exports = { initializeRAGTool };