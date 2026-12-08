use crate::Str;
pub(crate) use crate::{
    Db, InternedStr, InternedUri,
    ast::load_to_file,
    complete::{complete, source_up_to},
    query::{self, Decl, DeclKind, ModuleId, NodeLocation},
    uri_db, zeek,
};
use dashmap::DashMap;
use itertools::Itertools;
use rayon::prelude::*;
use rustc_hash::FxHashSet;
use salsa::Setter;
use serde::Deserialize;
use std::{
    fmt::Debug,
    path::PathBuf,
    sync::{Arc, Mutex},
};
use tower_lsp_server::{
    LanguageServer, LspService, Server,
    jsonrpc::{Error, Result},
    ls_types::{
        ClientCapabilities, CodeAction, CodeActionKind, CodeActionParams,
        CodeActionProviderCapability, CodeActionResponse, CompletionOptions, CompletionParams,
        CompletionResponse, DeclarationCapability, Diagnostic, DiagnosticSeverity,
        DidChangeTextDocumentParams, DidChangeWatchedFilesParams, DidCloseTextDocumentParams,
        DidOpenTextDocumentParams, DidSaveTextDocumentParams, DocumentFormattingParams,
        DocumentRangeFormattingParams, DocumentSymbol, DocumentSymbolParams,
        DocumentSymbolResponse, FileChangeType, FileEvent, FoldingRange, FoldingRangeParams,
        FoldingRangeProviderCapability, GotoDefinitionParams, GotoDefinitionResponse, Hover,
        HoverContents, HoverParams, HoverProviderCapability, ImplementationProviderCapability,
        InitializeParams, InitializeResult, InitializedParams, InlayHint, InlayHintKind,
        InlayHintLabel, InlayHintParams, InlayHintTooltip, LanguageString, Location, MarkedString,
        MarkupContent, MarkupKind, MessageType, NumberOrString, OneOf, ParameterInformation,
        ParameterLabel, Position, ProgressParams, ProgressParamsValue, ProgressToken, Range,
        ReferenceParams, RenameParams, SemanticTokensFullOptions, SemanticTokensOptions,
        SemanticTokensParams, SemanticTokensResult, SemanticTokensServerCapabilities,
        ServerCapabilities, ServerInfo, SignatureHelp, SignatureHelpOptions, SignatureHelpParams,
        SignatureInformation, SymbolInformation, SymbolKind, TextDocumentSyncCapability,
        TextDocumentSyncKind, TextEdit, Uri, WorkDoneProgress, WorkDoneProgressBegin,
        WorkDoneProgressCreateParams, WorkDoneProgressEnd, WorkDoneProgressReport, WorkspaceEdit,
        WorkspaceSymbolParams, WorkspaceSymbolResponse,
        notification::Progress,
        request::{
            GotoDeclarationResponse, GotoImplementationParams, GotoImplementationResponse,
            WorkDoneProgressCreate,
        },
    },
};
use tracing::{error, instrument, trace_span, warn};
use walkdir::WalkDir;

#[cfg(test)]
pub(crate) use test::TestDatabase;

/// Shared event-log slot used for test event capture. Protected by a Mutex so the
/// Salsa event callback (which only holds a clone) can write into it.
type EventLogSlot = Arc<Mutex<Option<Arc<Mutex<Vec<String>>>>>>;

#[salsa::db]
#[derive(Clone)]
pub struct Database {
    storage: salsa::Storage<Self>,
    sources: Arc<DashMap<Arc<Uri>, crate::SourceInput>>,
    file_list: Option<crate::FileList>,
    client_state: Option<crate::ClientState>,
    workspace_state: Option<crate::WorkspaceState>,

    #[cfg(test)]
    event_log: Option<Arc<Mutex<Vec<String>>>>,

    #[cfg(test)]
    event_slot: EventLogSlot,
}

#[salsa::db]
impl salsa::Database for Database {}

#[salsa::db]
impl crate::Db for Database {
    fn source_input(&self, uri: &Arc<Uri>) -> Option<crate::SourceInput> {
        self.sources.get(uri).map(|r| *r)
    }

    fn file_list(&self) -> Option<crate::FileList> {
        self.file_list
    }

    fn client_state(&self) -> Option<crate::ClientState> {
        self.client_state
    }

    fn workspace_state(&self) -> Option<crate::WorkspaceState> {
        self.workspace_state
    }
}

pub enum SourceUpdate {
    Remove(Arc<Uri>),
    Update(Arc<Uri>, Str),
}

impl Database {
    // Unsafe to call while background tasks hold Database clones -- Salsa's
    // cancellation mechanism uses `resume_unwind` which aborts under `panic = "abort"`.
    // Production code should use `Backend::update_sources` which handles this.
    fn update_sources(&mut self, updates: &[SourceUpdate]) {
        let mut needs_files_update = false;
        let mut files: FxHashSet<_> = self
            .file_list()
            .map_or_else(Arc::default, |fl| fl.files(self))
            .iter()
            .copied()
            .collect();

        for u in updates {
            match u {
                SourceUpdate::Update(uri, source) => {
                    let existing = self.sources.get(uri).map(|r| *r);
                    if let Some(input) = existing {
                        input.set_text(self).to(source.clone());
                    } else {
                        let input = crate::SourceInput::new(self, source.clone());
                        let interned = uri_db(self, Arc::clone(uri));
                        self.sources.insert(Arc::clone(uri), input);
                        files.insert(interned);
                        needs_files_update = true;
                    }
                }
                SourceUpdate::Remove(uri) => {
                    if self.sources.remove(uri).is_some() {
                        let interned = uri_db(self, Arc::clone(uri));
                        files.remove(&interned);
                        needs_files_update = true;
                    }
                }
            }
        }

        if needs_files_update && let Some(fl) = self.file_list {
            fl.set_files(self)
                .to(Arc::from(files.into_iter().collect::<Vec<_>>()));
        }
    }

    fn file_changed(&self, uri: Arc<Uri>) {
        // Precompute decls in this file.
        let uri = uri_db(self, uri);
        let _d = crate::query::decls(self, uri);
    }

    pub(crate) fn set_client_state(
        &mut self,
        capabilities: Arc<ClientCapabilities>,
        initialization_options: InitializationOptions,
    ) {
        if let Some(cs) = self.client_state {
            cs.set_capabilities(self).to(capabilities);
            cs.set_initialization_options(self)
                .to(initialization_options);
        }
    }

    pub(crate) fn set_workspace_state(
        &mut self,
        workspace_folders: Arc<[Uri]>,
        prefixes: Arc<[PathBuf]>,
    ) {
        if let Some(ws) = self.workspace_state {
            ws.set_workspace_folders(self).to(workspace_folders);
            ws.set_prefixes(self).to(prefixes);
        }
    }

    #[cfg(test)]
    pub(crate) fn set_prefixes(&mut self, prefixes: Arc<[PathBuf]>) {
        if let Some(ws) = self.workspace_state {
            ws.set_prefixes(self).to(prefixes);
        }
    }

    #[cfg(test)]
    pub(crate) fn set_capabilities(&mut self, capabilities: Arc<ClientCapabilities>) {
        if let Some(cs) = self.client_state {
            cs.set_capabilities(self).to(capabilities);
        }
    }

    #[cfg(test)]
    pub(crate) fn set_initialization_options(&mut self, opts: InitializationOptions) {
        if let Some(cs) = self.client_state {
            cs.set_initialization_options(self).to(opts);
        }
    }

    #[cfg(test)]
    pub(crate) fn enable_event_log(&mut self) {
        let log = Arc::new(Mutex::new(Vec::new()));
        if let Ok(mut slot) = self.event_slot.lock() {
            *slot = Some(Arc::clone(&log));
        }
        self.event_log = Some(log);
    }

    #[cfg(test)]
    pub(crate) fn take_events(&self) -> Vec<String> {
        self.event_log
            .as_ref()
            .map(|log| {
                #[allow(clippy::unwrap_used)]
                std::mem::take(&mut *log.lock().unwrap())
            })
            .unwrap_or_default()
    }
}

impl Default for Database {
    fn default() -> Self {
        let event_slot: EventLogSlot = Arc::default();
        let slot_ref = Arc::clone(&event_slot);
        let storage = salsa::Storage::new(Some(Box::new(move |event: salsa::Event| {
            if let salsa::EventKind::WillExecute { database_key } = event.kind
                && let Ok(guard) = slot_ref.lock()
                && let Some(log) = guard.as_ref()
                && let Ok(mut log) = log.lock()
            {
                log.push(format!("{database_key:?}"));
            }
        })));
        let mut db = Self {
            storage,
            sources: Arc::default(),
            file_list: None,
            client_state: None,
            workspace_state: None,
            #[cfg(test)]
            event_log: None,
            #[cfg(test)]
            event_slot,
        };
        let file_list = crate::FileList::new(&db, Arc::default());
        let client_state =
            crate::ClientState::new(&db, Arc::default(), InitializationOptions::new());
        let workspace_state = crate::WorkspaceState::new(&db, Arc::default(), Arc::default());
        db.file_list = Some(file_list);
        db.client_state = Some(client_state);
        db.workspace_state = Some(workspace_state);
        db
    }
}

impl Debug for Database {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Database").finish()
    }
}

struct Snapshot {
    db: Database,
}

impl Snapshot {
    fn query<T>(&self, f: impl FnOnce(&Database) -> T) -> Result<T> {
        let db = &self.db;
        salsa::Cancelled::catch(std::panic::AssertUnwindSafe(|| f(db)))
            .map_err(|_| Error::content_modified())
    }
}

#[derive(Debug, Default)]
pub struct Backend {
    pub client: Option<tower_lsp_server::Client>,
    state: tokio::sync::Mutex<Database>,
}

impl Backend {
    async fn snapshot(&self) -> Snapshot {
        let db = self.state.lock().await.clone();
        Snapshot { db }
    }

    async fn update_sources(&self, updates: &[SourceUpdate]) {
        self.state.lock().await.update_sources(updates);
    }
}

enum ParseResult {
    Ok,
    HasDiagnostics,
}

impl Backend {
    async fn client_message<M>(&self, level: MessageType, message: M)
    where
        M: std::fmt::Display,
    {
        if let Some(client) = &self.client {
            // Show warnings to the user.
            client.show_message(level, message).await;
        }
    }
    async fn warn_message<M>(&self, message: M)
    where
        M: std::fmt::Display,
    {
        self.client_message(MessageType::WARNING, message).await;
    }

    async fn progress_begin<T>(&self, title: T) -> Option<ProgressToken>
    where
        T: Into<String> + std::fmt::Display,
    {
        // Short circuit progress report if client doesn't support it.
        let has_work_done_progress = {
            let state = self.snapshot().await;
            state
                .query(|db| {
                    db.client_state().is_some_and(|cs| {
                        cs.capabilities(db)
                            .window
                            .as_ref()
                            .and_then(|w| w.work_done_progress)
                            .unwrap_or(false)
                    })
                })
                .unwrap_or(false)
        };
        if !has_work_done_progress {
            return None;
        }

        let token = ProgressToken::String(format!("zeek-language-server/{title}"));

        if let Some(client) = &self.client {
            client
                .send_request::<WorkDoneProgressCreate>(WorkDoneProgressCreateParams {
                    token: token.clone(),
                })
                .await
                .ok()?;

            let params = ProgressParams {
                token: token.clone(),
                value: ProgressParamsValue::WorkDone(WorkDoneProgress::Begin(
                    WorkDoneProgressBegin {
                        title: title.into(),
                        ..WorkDoneProgressBegin::default()
                    },
                )),
            };
            client.send_notification::<Progress>(params).await;
        }

        Some(token)
    }

    async fn progress_end(&self, token: Option<ProgressToken>) {
        let Some(token) = token else {
            return;
        };

        if let Some(client) = &self.client {
            let params = ProgressParams {
                token: token.clone(),
                value: ProgressParamsValue::WorkDone(WorkDoneProgress::End(
                    WorkDoneProgressEnd::default(),
                )),
            };
            client.send_notification::<Progress>(params).await;
        }
    }

    async fn progress(&self, token: Option<ProgressToken>, message: Option<String>) {
        let Some(token) = token else {
            return;
        };

        if let Some(client) = &self.client {
            let params = ProgressParams {
                token,
                value: ProgressParamsValue::WorkDone(WorkDoneProgress::Report(
                    WorkDoneProgressReport {
                        message,
                        percentage: None,
                        ..WorkDoneProgressReport::default()
                    },
                )),
            };

            client.send_notification::<Progress>(params).await;
        }
    }

    async fn file_changed(&self, uri: Arc<Uri>) -> Result<ParseResult> {
        if let Some(client) = &self.client {
            let state = self.snapshot().await;
            let diags: Vec<_> = state.query(|db| {
                db.file_changed(Arc::clone(&uri));

                let uri = uri_db(db, Arc::clone(&uri));
                match crate::parse::parse(db, uri) {
                    Some(tree) => tree_diagnostics(&tree.root_node()).collect(),
                    _ => Vec::new(),
                }
            })?;

            drop(state);

            let parse_result = if diags.is_empty() {
                ParseResult::Ok
            } else {
                ParseResult::HasDiagnostics
            };

            client
                .publish_diagnostics((*uri).clone(), diags, None)
                .await;

            return Ok(parse_result);
        }

        Ok(ParseResult::Ok)
    }

    pub async fn visible_files(&self) -> Result<Vec<Uri>> {
        let system_files = zeek::system_files()
            .await
            .map_err(|e| {
                error!("could not read system files: {e}");
                Error::internal_error()
            })?
            .filter_map(|f| Uri::from_file_path(f.path));

        let workspace_folders = {
            let state = self.snapshot().await;
            state.query(|db| {
                db.workspace_state()
                    .map_or_else(Arc::default, |ws| ws.workspace_folders(db))
            })?
        };

        let workspace_files = workspace_folders
            .iter()
            .filter_map(Uri::to_file_path)
            .flat_map(|dir| {
                WalkDir::new(dir)
                    .into_iter()
                    .filter_map(std::result::Result::ok)
                    .filter(|e| !e.file_type().is_dir())
                    .filter_map(|f| {
                        if f.path().extension()? == "zeek" {
                            Uri::from_file_path(f.path())
                        } else {
                            None
                        }
                    })
                    .collect::<Vec<_>>()
            });

        Ok(system_files.chain(workspace_files).collect())
    }

    /// This is wrapper around `zeek::check` directly publishing diagnostics.
    async fn check(&self, uri: Uri, version: Option<i32>) {
        // If we have not client to publish to there is no need to run checks.
        let Some(client) = &self.client else {
            return;
        };

        let Some(file) = uri.to_file_path() else {
            return;
        };

        // Figure out a directory to run the check from. If there is any workspace folder we just
        // pick the first one (TODO: this might be incorrect if there are multiple folders given);
        // else use the directory the file is in.
        let Ok(workspace_folders) = ({
            let state = self.snapshot().await;
            state.query(|db| {
                db.workspace_state()
                    .map_or_else(Arc::default, |ws| ws.workspace_folders(db))
            })
        }) else {
            return;
        };
        let workspace_folder = workspace_folders.first().and_then(Uri::to_file_path);

        let checks = if let Some(folder) = workspace_folder {
            zeek::check(&file, folder).await
        } else {
            let Some(file_dir) = file.parent() else {
                return;
            };
            zeek::check(&file, file_dir).await
        };

        let checks = match checks {
            Ok(xs) => xs,
            Err(e) => {
                error!("could not check file with 'zeek': {e}");
                return;
            }
        };

        let diags = checks
            .into_iter()
            // Only look at diagnostics for the saved file.
            // TODO(bbannier): We could look at all files here.
            .filter(|c| c.file == file.to_string_lossy())
            .map(|c| {
                // Zeek positions index starting with one.
                let line = if c.line == 0 { 0 } else { c.line - 1 };
                let position = Position::new(line, 0);

                let severity = Some(match c.kind {
                    zeek::ErrorKind::Error => DiagnosticSeverity::ERROR,
                    zeek::ErrorKind::Warning => DiagnosticSeverity::WARNING,
                });

                Diagnostic::new(
                    Range::new(position, position),
                    severity,
                    None,
                    Some("zeek".to_string()),
                    c.message,
                    None,
                    None,
                )
            })
            .collect();

        client.publish_diagnostics(uri, diags, version).await;
    }
}

impl LanguageServer for Backend {
    #[instrument]
    async fn initialize(&self, params: InitializeParams) -> Result<InitializeResult> {
        let workspace_folders = params
            .workspace_folders
            .map_or_else(Vec::new, |xs| xs.into_iter().map(|x| x.uri).collect());

        // Resolve async values before acquiring the lock.
        let prefixes = match zeek::prefixes(None).await {
            Ok(prefixes) => Some(Arc::from(prefixes.collect::<Vec<_>>())),
            Err(e) => {
                self.warn_message(format!(
                    "cannot detect Zeek prefixes, results will be incomplete or incorrect: {e}"
                ))
                .await;
                None
            }
        };
        let has_zeek_format = zeek::has_format().await;

        let initialization_options = {
            let mut state = self.state.lock().await;
            state.set_client_state(
                Arc::new(params.capabilities),
                params
                    .initialization_options
                    .and_then(|options| serde_json::from_value(options).ok())
                    .unwrap_or_else(InitializationOptions::new),
            );
            state.set_workspace_state(Arc::from(workspace_folders), prefixes.unwrap_or_default());
            state
                .client_state()
                .map_or_else(InitializationOptions::new, |cs| {
                    cs.initialization_options(&*state)
                })
        };

        Ok(InitializeResult {
            capabilities: ServerCapabilities {
                text_document_sync: Some(TextDocumentSyncCapability::Kind(
                    TextDocumentSyncKind::FULL,
                )),
                hover_provider: Some(HoverProviderCapability::Simple(true)),
                document_symbol_provider: Some(OneOf::Left(true)),
                workspace_symbol_provider: Some(OneOf::Left(true)),
                completion_provider: Some(CompletionOptions {
                    trigger_characters: Some(vec!["$".into(), ":".into()]),
                    ..CompletionOptions::default()
                }),
                declaration_provider: Some(DeclarationCapability::Simple(true)),
                definition_provider: Some(OneOf::Left(true)),
                implementation_provider: Some(ImplementationProviderCapability::Simple(true)),
                signature_help_provider: Some(SignatureHelpOptions {
                    trigger_characters: Some(vec!["(".into(), ",".into()]),
                    ..SignatureHelpOptions::default()
                }),
                folding_range_provider: Some(FoldingRangeProviderCapability::Simple(true)),
                document_formatting_provider: Some(OneOf::Left(has_zeek_format)),
                document_range_formatting_provider: Some(OneOf::Left(has_zeek_format)),
                code_action_provider: Some(CodeActionProviderCapability::Simple(true)),
                inlay_hint_provider: Some(OneOf::Left(true)),
                references_provider: Some(OneOf::Left(initialization_options.references)),
                rename_provider: Some(OneOf::Left(initialization_options.rename)),
                semantic_tokens_provider: if initialization_options.semantic_highlighting {
                    Some(SemanticTokensServerCapabilities::SemanticTokensOptions(
                        SemanticTokensOptions {
                            legend: semantic_tokens::legend(),
                            full: Some(SemanticTokensFullOptions::Bool(true)),
                            ..SemanticTokensOptions::default()
                        },
                    ))
                } else {
                    None
                },
                ..ServerCapabilities::default()
            },
            server_info: Some(ServerInfo {
                name: env!("CARGO_PKG_NAME").to_string(),
                version: Some(env!("CARGO_PKG_VERSION").to_string()),
            }),
            ..InitializeResult::default()
        })
    }

    #[instrument]
    async fn initialized(&self, _: InitializedParams) {
        // Load all currently visible files. These are likely only files in system prefixes.
        if let Ok(files) = self.visible_files().await {
            let update = self.did_change_watched_files(DidChangeWatchedFilesParams {
                changes: files
                    .iter()
                    .map(|f| FileEvent::new(f.clone(), FileChangeType::CREATED))
                    .collect(),
            });
            update.await;
        }
    }

    #[instrument]
    async fn shutdown(&self) -> Result<()> {
        Ok(())
    }

    #[instrument]
    async fn did_change_watched_files(&self, params: DidChangeWatchedFilesParams) {
        let progress_token = self.progress_begin("Indexing").await;

        self.progress(
            progress_token.clone(),
            Some("refreshing sources".to_string()),
        )
        .await;

        {
            let span = trace_span!("updating");
            let _enter = span.enter();

            let (updates, removals): (Vec<_>, Vec<_>) = params
                .changes
                .into_par_iter()
                .partition(|c| matches!(c.typ, FileChangeType::CREATED | FileChangeType::CHANGED));

            let removals = removals
                .into_par_iter()
                .map(|c| SourceUpdate::Remove(Arc::new(c.uri)));

            let updates = updates.into_iter().map(|c| {
                tokio::spawn(async move {
                    let source = match tokio::fs::read_to_string(c.uri.path().as_str()).await {
                        Ok(s) => s,
                        Err(e) => {
                            let path = &c.uri.path();
                            warn!("failed to read '{path}': {e}");
                            return None;
                        }
                    };

                    Some(SourceUpdate::Update(Arc::new(c.uri), source.into()))
                })
            });
            let updates = futures::future::join_all(updates).await;
            let updates = updates
                .into_par_iter()
                .flat_map(std::result::Result::ok)
                .flatten();

            let changes = removals.chain(updates).collect::<Vec<_>>();

            // Update files.
            self.update_sources(&changes).await;
        }

        // Preload expensive information. Ultimately we want to be able to load implicit
        // declarations quickly since they are on the critical part of getting the user to useful
        // completions right after server startup.
        //
        // We explicitly precompute per-file information here so we can parallelize this work.

        self.progress(progress_token.clone(), Some("declarations".to_string()))
            .await;
        let state = self.snapshot().await;
        let preloaded_decls = state.query(|db| {
            let span = trace_span!("preloading");
            let _enter = span.enter();

            let files = db.file_list().map_or_else(Arc::default, |fl| fl.files(db));

            files
                .iter()
                .map(|f| {
                    let f = *f;
                    let db = db.clone();
                    tokio::spawn(async move {
                        let _x = crate::query::decls(&db, f);
                        let _x = crate::ast::loaded_files(&db, f);
                    })
                })
                .collect::<Vec<_>>()
        });
        let Ok(preloaded_decls) = preloaded_decls else {
            return;
        };
        futures::future::join_all(preloaded_decls).await;
        drop(state);

        // Reload implicit declarations.
        self.progress(progress_token.clone(), Some("implicit loads".to_string()))
            .await;
        {
            let state = self.snapshot().await;
            let _ = state.query(|db| crate::ast::implicit_decls(db));
        }

        self.progress_end(progress_token).await;
    }

    #[instrument]
    async fn did_open(&self, params: DidOpenTextDocumentParams) {
        let uri = Arc::new(params.text_document.uri.clone());

        self.update_sources(&[SourceUpdate::Update(
            Arc::clone(&uri),
            params.text_document.text.into(),
        )])
        .await;

        // Reload implicit declarations since their result depends on the list of known files and
        // is on the critical path for e.g., completion.
        {
            let state = self.snapshot().await;
            let _ = state.query(|db| crate::ast::implicit_decls(db));
        }

        let file_changed = self.file_changed(uri).await;

        match file_changed {
            Err(e) => {
                error!("could not apply file change: {e}");
            }
            Ok(ParseResult::Ok) => {
                self.check(params.text_document.uri, Some(params.text_document.version))
                    .await;
            }
            Ok(ParseResult::HasDiagnostics) => {
                // Do not bother checking the file with zeek if it has parse errors.
            }
        }
    }

    #[instrument]
    async fn did_change(&self, params: DidChangeTextDocumentParams) {
        let Some(changes) = params.content_changes.first() else {
            error!("more than one change received even though we only advertize full update mode");
            return;
        };

        assert!(changes.range.is_none(), "unexpected diff mode");

        let uri = Arc::new(params.text_document.uri);

        self.update_sources(&[SourceUpdate::Update(
            Arc::clone(&uri),
            changes.text.as_str().into(),
        )])
        .await;

        // Diagnostics are already triggered from `file_changed`.
        if let Err(e) = self.file_changed(uri).await {
            error!("could not apply file change: {e}");
        }
    }

    #[instrument]
    async fn did_save(&self, params: DidSaveTextDocumentParams) {
        self.check(params.text_document.uri, None).await;
    }

    #[instrument]
    async fn did_close(&self, params: DidCloseTextDocumentParams) {
        // If a file is closed it means the full state of the document
        // is now on disk and we can run a check on it.
        self.check(params.text_document.uri, None).await;
    }

    #[allow(clippy::too_many_lines)]
    #[instrument]
    async fn hover(&self, params: HoverParams) -> Result<Option<Hover>> {
        let params = params.text_document_position_params;

        let uri = Arc::new(params.text_document.uri);

        let state = self.snapshot().await;
        state.query(|db| {
            let uri = uri_db(db, Arc::clone(&uri));
            let Some(source) = crate::source(db, uri) else {
                return Ok(None);
            };

            let tree = crate::parse::parse(db, uri);
            let Some(tree) = tree.as_ref() else {
                return Ok(None);
            };

            let node = tree.root_node();
            let position = params.position;
            let Some(node) = node.named_descendant_for_position(position) else {
                return Ok(None);
            };

            let text = node.utf8_text(source.as_bytes()).map_err(|e| {
                error!("could not get source text: {}", e);
                Error::internal_error()
            })?;

            let mut contents = Vec::new();

            match node.kind() {
                "id" => {
                    if let Some(decl) = &crate::ast::resolve(db, NodeLocation::from_node(uri, node))
                    {
                        let kind = match decl.kind {
                            DeclKind::Global => "global",
                            DeclKind::Option => "option",
                            DeclKind::Const => "constant",
                            DeclKind::Redef => "redef",
                            DeclKind::RedefEnum(_) => "redef enum",
                            DeclKind::RedefRecord(_) => "redef record",
                            DeclKind::Enum(_) => "enum",
                            DeclKind::Type(_) => "record",
                            DeclKind::FuncDef(_) | DeclKind::FuncDecl(_) => "function",
                            DeclKind::HookDef(_) | DeclKind::HookDecl(_) => "hook",
                            DeclKind::EventDef(_) | DeclKind::EventDecl(_) => "event",
                            DeclKind::Variable => "variable",
                            DeclKind::Field(_) => "field",
                            DeclKind::EnumMember => "enum member",
                            DeclKind::Index(_, _) => "indexing result",
                            DeclKind::Module => "module",
                            DeclKind::Builtin(_) => "builtin",
                        };

                        contents.push(MarkedString::String(format!(
                            "### {kind} `{id}`",
                            id = decl.fqid
                        )));

                        if let Some(typ) = crate::ast::typ(db, Arc::clone(decl)) {
                            contents.push(MarkedString::String(format!("Type: `{}`", typ.fqid)));
                        }

                        contents.push(MarkedString::String(decl.documentation.to_string()));
                    }
                }
                "file" => {
                    let file = PathBuf::from(text);
                    let files: Vec<_> = db
                        .file_list()
                        .map_or_else(Arc::default, |fl| fl.files(db))
                        .iter()
                        .map(|f| f.uri(db))
                        .collect();
                    let uri = load_to_file(
                        &file,
                        uri.uri(db).as_ref(),
                        &files,
                        db.workspace_state()
                            .map_or_else(Arc::default, |ws| ws.prefixes(db))
                            .as_ref(),
                    );
                    if let Some(uri) = uri {
                        contents.push(MarkedString::String(format!("`{}`", uri.path())));
                    }
                }
                "comment_body" => {
                    // If we are in a zeekygen comment try to recover an identifier under the cursor and use it as target.
                    let try_update = |contents: &mut Vec<_>| {
                        let symbol = word_at_position(&source, position)?;

                        if let Some(docs) = fuzzy_search_symbol(db, &symbol)
                            // Filter out event implementations.
                            .filter(|(_, d)| !matches!(d.kind, DeclKind::EventDef(_)))
                            .sorted_by(|(r1, _), (r2, _)| r1.total_cmp(r2))
                            .next_back()
                            .map(|(_, d)| d.documentation.to_string())
                        {
                            contents.push(MarkedString::String(docs));
                        }
                        Some(())
                    };
                    try_update(&mut contents);
                }
                _ => {}
            }

            // In debug builds always debug AST nodes; in release mode honor the client config.
            #[cfg(all(debug_assertions, not(test)))]
            let debug_ast_nodes = true;
            #[cfg(not(all(debug_assertions, not(test))))]
            let debug_ast_nodes = db
                .client_state()
                .map_or_else(InitializationOptions::new, |cs| {
                    cs.initialization_options(db)
                })
                .debug_ast_nodes;

            if debug_ast_nodes {
                contents.push(MarkedString::LanguageString(LanguageString {
                    value: node.to_sexp().to_string(),
                    language: "lisp".into(),
                }));
            }

            Ok(Some(Hover {
                contents: HoverContents::Array(contents),
                range: Some(node.range()),
            }))
        })?
    }

    #[instrument]
    async fn document_symbol(
        &self,
        params: DocumentSymbolParams,
    ) -> Result<Option<DocumentSymbolResponse>> {
        let uri = Arc::new(params.text_document.uri);

        let symbol = |d: &Decl| -> Option<DocumentSymbol> {
            let loc = d.loc.as_ref()?;

            #[allow(deprecated)]
            Some(DocumentSymbol {
                name: d.id.to_string(),
                range: loc.range,
                selection_range: loc.selection_range,
                kind: to_symbol_kind(&d.kind),
                deprecated: None,
                detail: None,
                tags: None,
                children: match &d.kind {
                    DeclKind::Type(fields)
                    | DeclKind::RedefRecord(fields)
                    | DeclKind::Enum(fields)
                    | DeclKind::RedefEnum(fields) => Some(
                        fields
                            .iter()
                            .filter_map(|f| {
                                let loc = &f.loc.as_ref()?;
                                Some(DocumentSymbol {
                                    name: f.id.to_string(),
                                    range: loc.range,
                                    selection_range: loc.selection_range,
                                    deprecated: None,
                                    children: None,
                                    kind: to_symbol_kind(&f.kind),
                                    tags: None,
                                    detail: None,
                                })
                            })
                            .collect(),
                    ),
                    _ => None,
                },
            })
        };

        let state = self.snapshot().await;
        state.query(|db| {
            // Even though a valid source file can only contain a single module, one can still make
            // declarations in other modules. Preserve file order so that if a module is reopened
            // each contiguous block gets its own namespace symbol with a correct range.
            // Show declarations under their module, or at the top-level if they aren't in a module.
            let uri = uri_db(db, Arc::clone(&uri));
            let decls = crate::query::decls(db, uri);
            let mut decls = decls
                .iter()
                // Filter out top-level enum members since they are also exposed inside their enum here.
                .filter(|d| d.kind != DeclKind::EnumMember)
                .collect::<Vec<_>>();
            decls.sort_by_key(|d| d.loc.as_ref().map(|l| l.range.start));
            let (decls_with_mod, decls_without_mod): (Vec<_>, _) =
                decls.into_iter().partition(|d| d.module != ModuleId::None);

            let modules: Vec<_> = decls_with_mod
                .into_iter()
                .chunk_by(|d| &d.module)
                .into_iter()
                .map(|(m, decls)| {
                    let children: Vec<_> = decls.filter_map(symbol).collect();
                    let range = children
                        .iter()
                        .map(|s| s.range)
                        .reduce(|a, b| Range::new(a.start.min(b.start), a.end.max(b.end)))
                        .unwrap_or_default();
                    #[allow(deprecated)]
                    DocumentSymbol {
                        name: format!("{m}"),
                        kind: SymbolKind::NAMESPACE,
                        children: Some(children),
                        range,
                        selection_range: range,
                        deprecated: None,
                        detail: None,
                        tags: None,
                    }
                })
                .chain(decls_without_mod.into_iter().filter_map(symbol))
                .collect();

            Ok(Some(DocumentSymbolResponse::Nested(modules)))
        })?
    }

    #[instrument]
    async fn symbol(
        &self,
        params: WorkspaceSymbolParams,
    ) -> Result<Option<WorkspaceSymbolResponse>> {
        let query = params.query.to_lowercase();

        let state = self.snapshot().await;
        state.query(|db| {
            let symbols = fuzzy_search_symbol(db, &query)
                .filter_map(|(_, d)| {
                    let loc = d.loc.as_ref()?;

                    #[allow(deprecated)]
                    Some(SymbolInformation {
                        name: d.fqid.to_string(),
                        kind: to_symbol_kind(&d.kind),

                        location: Location::new((*loc.uri.uri(db)).clone(), loc.range),
                        container_name: Some(format!("{}", d.module)),

                        tags: None,
                        deprecated: None,
                    })
                })
                .collect();

            Ok(Some(WorkspaceSymbolResponse::Flat(symbols)))
        })?
    }

    #[instrument]
    async fn completion(&self, params: CompletionParams) -> Result<Option<CompletionResponse>> {
        let state = self.snapshot().await;
        state.query(|db| complete(db, params))
    }

    #[instrument]
    async fn goto_definition(
        &self,
        params: GotoDefinitionParams,
    ) -> Result<Option<GotoDefinitionResponse>> {
        let params = params.text_document_position_params;
        let uri = Arc::new(params.text_document.uri);
        let position = params.position;

        let state = self.snapshot().await;
        state.query(|db| {
            let uri = uri_db(db, Arc::clone(&uri));
            let tree = crate::parse::parse(db, uri);
            let Some(tree) = tree.as_ref() else {
                return Ok(None);
            };
            let Some(node) = tree.root_node().named_descendant_for_position(position) else {
                return Ok(None);
            };
            let Some(source) = crate::source(db, uri) else {
                return Ok(None);
            };

            let location = match node.kind() {
                "id" => crate::ast::resolve(db, NodeLocation::from_node(uri, node)).and_then(|d| {
                    let loc = &d.loc.as_ref()?;
                    Some(Location::new((*loc.uri.uri(db)).clone(), loc.range))
                }),
                "file" => {
                    let Ok(text) = node.utf8_text(source.as_bytes()).map_err(|e| {
                        error!("could not get source text: {}", e);
                        Error::internal_error()
                    }) else {
                        return Ok(None);
                    };

                    let file = PathBuf::from(text);
                    let files: Vec<_> = db
                        .file_list()
                        .map_or_else(Arc::default, |fl| fl.files(db))
                        .iter()
                        .map(|f| f.uri(db))
                        .collect();
                    load_to_file(
                        &file,
                        uri.uri(db).as_ref(),
                        &files,
                        db.workspace_state()
                            .map_or_else(Arc::default, |ws| ws.prefixes(db))
                            .as_ref(),
                    )
                    .map(|uri| Location::new((*uri).clone(), Range::default()))
                }
                "comment_body" => {
                    // If we are in a zeekygen comment try to recover an
                    // identifier under the cursor and use it as target.
                    let Some(symbol) = word_at_position(&source, position) else {
                        return Ok(None);
                    };
                    fuzzy_search_symbol(db, &symbol)
                        // Filter out event implementations.
                        .filter(|(_, d)| !matches!(d.kind, DeclKind::EventDef(_)))
                        .sorted_by(|(r1, _), (r2, _)| r1.total_cmp(r2))
                        .next_back()
                        .and_then(|(_, d)| d.loc)
                        .map(|l| Location::new((*l.uri.uri(db)).clone(), l.range))
                }
                _ => None,
            };

            Ok(location.map(GotoDefinitionResponse::Scalar))
        })?
    }

    #[instrument]
    async fn signature_help(&self, params: SignatureHelpParams) -> Result<Option<SignatureHelp>> {
        let uri = Arc::new(params.text_document_position_params.text_document.uri);
        let position = params.text_document_position_params.position;

        let state = self.snapshot().await;
        state.query(|db| {
            let uri = uri_db(db, Arc::clone(&uri));
            let Some(source) = crate::source(db, uri) else {
                return Ok(None);
            };
            let Some(tree) = crate::parse::parse(db, uri) else {
                return Ok(None);
            };

            let Some((node, active_parameter)) = call_context(&source, position, &tree) else {
                return Ok(None);
            };

            let Ok(id) = node.utf8_text(source.as_bytes()) else {
                return Ok(None);
            };

            let Some(f) = crate::ast::resolve_id(db, id.into(), NodeLocation::from_node(uri, node))
            else {
                return Ok(None);
            };

            let (DeclKind::FuncDecl(signature)
            | DeclKind::FuncDef(signature)
            | DeclKind::EventDecl(signature)
            | DeclKind::EventDef(signature)
            | DeclKind::HookDecl(signature)
            | DeclKind::HookDef(signature)) = &f.kind
            else {
                return Ok(None);
            };

            // Recompute `tree` and `source` in the context of the function declaration.
            let Some(loc) = &f.loc else { return Ok(None) };
            let uri = loc.uri;
            let Some(tree) = crate::parse::parse(db, uri) else {
                return Ok(None);
            };
            let Some(source) = crate::source(db, uri) else {
                return Ok(None);
            };

            let (label, parameters) = signature_label(f.id, signature, &tree, &source);

            Ok(Some(SignatureHelp {
                signatures: vec![SignatureInformation {
                    label,
                    documentation: None,
                    parameters,
                    active_parameter,
                }],
                active_signature: None,
                active_parameter: None,
            }))
        })?
    }

    #[instrument]
    async fn folding_range(&self, params: FoldingRangeParams) -> Result<Option<Vec<FoldingRange>>> {
        fn compute_folds(n: query::Node, include_self: bool) -> Vec<FoldingRange> {
            let range = n.range();
            let mut folds = if include_self {
                vec![FoldingRange {
                    start_line: range.start.line,
                    start_character: Some(range.start.character),
                    end_line: range.end.line,
                    end_character: Some(range.end.character),
                    ..FoldingRange::default()
                }]
            } else {
                Vec::new()
            };

            for child in n.named_children_not("nl") {
                folds.extend(compute_folds(child, true));
            }

            folds
        }

        let state = self.snapshot().await;
        state.query(|db| {
            let uri = uri_db(db, Arc::new(params.text_document.uri));
            let tree = crate::parse::parse(db, uri);
            Ok(tree.map(|t| compute_folds(t.root_node(), false)))
        })?
    }

    #[instrument]
    async fn formatting(&self, params: DocumentFormattingParams) -> Result<Option<Vec<TextEdit>>> {
        let uri = Arc::new(params.text_document.uri);

        let state = self.snapshot().await;
        let Some((source, range)) = state.query(|db| {
            let uri = uri_db(db, Arc::clone(&uri));
            let source = crate::source(db, uri)?;
            let range = crate::parse::parse(db, uri)?.root_node().range();
            Some((source, range))
        })?
        else {
            return Ok(None);
        };
        drop(state);

        let Ok(formatted) = zeek::format(&source).await else {
            // Swallow errors from zeek-format, we likely already emitted a diagnostic.
            return Ok(None);
        };

        Ok(Some(vec![TextEdit::new(range, formatted)]))
    }

    #[instrument]
    async fn range_formatting(
        &self,
        params: DocumentRangeFormattingParams,
    ) -> Result<Option<Vec<TextEdit>>> {
        let uri = Arc::new(params.text_document.uri);

        let state = self.snapshot().await;
        let Some(source) = state.query(|db| {
            let uri = uri_db(db, Arc::clone(&uri));
            crate::source(db, uri)
        })?
        else {
            return Ok(None);
        };
        drop(state);

        let start = params.range.start;
        let end = params.range.end;
        let num_lines = if start.line > end.line {
            return Ok(None);
        } else {
            end.line - start.line
        };

        let lines = source
            .lines()
            .skip(start.line as usize)
            .take(num_lines as usize)
            .join("\n");

        let Ok(formatted) = zeek::format(&lines).await else {
            // Swallow errors from zeek-format, we likely already emitted a diagnostic.
            return Ok(None);
        };

        Ok(Some(vec![TextEdit::new(params.range, formatted)]))
    }

    #[instrument]
    async fn goto_declaration(
        &self,
        params: GotoDefinitionParams,
    ) -> Result<Option<GotoDeclarationResponse>> {
        let params = params.text_document_position_params;
        let uri = Arc::new(params.text_document.uri);
        let position = params.position;

        let state = self.snapshot().await;
        state.query(|db| {
            let uri = uri_db(db, Arc::clone(&uri));
            let tree = crate::parse::parse(db, uri);
            let Some(tree) = tree.as_ref() else {
                return Ok(None);
            };

            let Some(node) = tree.root_node().named_descendant_for_position(position) else {
                return Ok(None);
            };

            let Some(decl) = crate::ast::resolve(db, NodeLocation::from_node(uri, node)) else {
                return Ok(None);
            };

            let decl = match &decl.kind {
                // We are done as we have found a declaration.
                DeclKind::EventDecl(_) | DeclKind::FuncDecl(_) | DeclKind::HookDecl(_) => {
                    Some((*decl).clone())
                }
                // If we resolved to a definition, look for the declaration.
                DeclKind::EventDef(_) | DeclKind::FuncDef(_) | DeclKind::HookDef(_) => {
                    crate::query::decls(db, uri)
                        .iter()
                        .chain(crate::ast::implicit_decls(db).iter())
                        .chain(crate::ast::explicit_decls_recursive(db, uri).iter())
                        .filter(|&d| {
                            matches!(
                                &d.kind,
                                DeclKind::EventDecl(_)
                                    | DeclKind::FuncDecl(_)
                                    | DeclKind::HookDecl(_)
                            )
                        })
                        .find(|&d| d.id == decl.id)
                        .cloned()
                }
                _ => None,
            };

            Ok(decl.and_then(|d| {
                let loc = &d.loc.as_ref()?;
                Some(GotoDeclarationResponse::Scalar(Location::new(
                    (*loc.uri.uri(db)).clone(),
                    loc.range,
                )))
            }))
        })?
    }

    #[instrument]
    async fn goto_implementation(
        &self,
        params: GotoImplementationParams,
    ) -> Result<Option<GotoImplementationResponse>> {
        let params = params.text_document_position_params;
        let uri = Arc::new(params.text_document.uri);
        let position = params.position;

        let state = self.snapshot().await;
        state.query(|db| {
            let uri = uri_db(db, Arc::clone(&uri));
            let tree = crate::parse::parse(db, uri);
            let Some(tree) = tree.as_ref() else {
                return Ok(None);
            };

            let Some(node) = tree.root_node().named_descendant_for_position(position) else {
                return Ok(None);
            };

            let Some(decl) = crate::ast::resolve(db, NodeLocation::from_node(uri, node)) else {
                return Ok(None);
            };

            if !matches!(
                &decl.kind,
                DeclKind::EventDecl(_) | DeclKind::FuncDecl(_) | DeclKind::HookDecl(_)
            ) {
                return Ok(None);
            }

            let files = db.file_list().map_or_else(Arc::default, |fl| fl.files(db));
            let response = files
                .iter()
                .flat_map(|f| {
                    crate::query::decls(db, *f)
                        .iter()
                        .cloned()
                        .collect::<Vec<_>>()
                })
                .filter(|d| {
                    matches!(
                        &d.kind,
                        DeclKind::EventDef(_) | DeclKind::FuncDef(_) | DeclKind::HookDef(_)
                    )
                })
                .filter_map(|d| {
                    let loc = &d.loc.as_ref()?;
                    if d.id == decl.id {
                        Some(Location::new((*loc.uri.uri(db)).clone(), loc.range))
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>();

            Ok(Some(response.into()))
        })?
    }

    #[instrument]
    async fn code_action(&self, params: CodeActionParams) -> Result<Option<CodeActionResponse>> {
        // For now we only work on the first diagnostic on something missing in the source.
        let Some(diag) = params
            .context
            .diagnostics
            .iter()
            .find(|d| d.code == Some(NumberOrString::Number(ERROR_CODE_IS_MISSING)))
        else {
            return Ok(None);
        };

        let uri = Arc::new(params.text_document.uri);
        let state = self.snapshot().await;
        state.query(|db| {
            let uri = uri_db(db, Arc::clone(&uri));
            let Some(missing) = crate::parse::parse(db, uri).and_then(|t| {
                t.root_node().errors().find_map(|err| {
                    // Filter out `MISSING` nodes at the diagnostic.
                    if err.is_missing() && err.range() == diag.range {
                        // `kind` holds the fix for the `MISSING` error.
                        Some(err.kind().to_string())
                    } else {
                        None
                    }
                })
            }) else {
                return Ok(None);
            };

            let edit = Some(WorkspaceEdit::new(
                [(
                    (*uri.uri(db)).clone(),
                    vec![{ TextEdit::new(diag.range, missing.clone()) }],
                )]
                .into_iter()
                .collect(),
            ));

            Ok(Some(CodeActionResponse::from(vec![
                CodeAction {
                    title: format!("Insert missing '{missing}'"),
                    kind: Some(CodeActionKind::QUICKFIX),
                    edit,
                    ..CodeAction::default()
                }
                .into(),
            ])))
        })?
    }

    #[allow(clippy::too_many_lines)]
    #[instrument]
    async fn inlay_hint(&self, params: InlayHintParams) -> Result<Option<Vec<InlayHint>>> {
        let uri = Arc::new(params.text_document.uri);
        let range = params.range;

        let state = self.snapshot().await;
        let (param_tasks, var_tasks) = state.query(|db| {
            let uri = uri_db(db, Arc::clone(&uri));
            let opts = db
                .client_state()
                .map_or_else(InitializationOptions::new, |cs| {
                    cs.initialization_options(db)
                });

            let param_tasks = if opts.inlay_hints_parameters {
                crate::query::function_calls(db, uri)
                    .iter()
                    .filter(|c| c.f.range.start >= range.start && c.f.range.end <= range.end)
                    .map(|c| {
                        let db = db.clone();
                        let c = c.clone();
                        tokio::spawn(async move {
                            match &crate::ast::resolve(&db, c.f)?.kind {
                                DeclKind::FuncDef(s)
                                | DeclKind::FuncDecl(s)
                                | DeclKind::HookDef(s)
                                | DeclKind::HookDecl(s)
                                | DeclKind::EventDef(s)
                                | DeclKind::EventDecl(s) => Some(
                                    c.args
                                        .into_iter()
                                        .zip(s.args.iter())
                                        .filter_map(|(p, a)| {
                                            // If the argument has the same name as the parameter do
                                            // not set an inlay hint.
                                            let uri = p.uri;
                                            let tree = crate::parse::parse(&db, uri)?;
                                            let node = tree
                                                .root_node()
                                                .named_descendant_for_point_range(p.range)?;
                                            let source = crate::source(&db, uri)?;
                                            let maybe_id =
                                                node.utf8_text(source.as_bytes()).ok()?;
                                            if maybe_id == a.id {
                                                return None;
                                            }

                                            Some(InlayHint {
                                                position: p.range.start,
                                                label: InlayHintLabel::String(format!("{}:", a.id)),
                                                kind: Some(InlayHintKind::PARAMETER),
                                                text_edits: None,
                                                tooltip: Some(InlayHintTooltip::MarkupContent(
                                                    MarkupContent {
                                                        kind: MarkupKind::Markdown,
                                                        value: a.documentation.to_string(),
                                                    },
                                                )),
                                                padding_left: None,
                                                padding_right: Some(true),
                                                data: None,
                                            })
                                        })
                                        .collect::<Vec<_>>(),
                                ),
                                _ => None,
                            }
                        })
                    })
                    .collect::<Vec<_>>()
            } else {
                Vec::default()
            };

            let var_tasks = if opts.inlay_hints_variables {
                crate::query::untyped_var_decls(db, uri)
                    .iter()
                    .filter(|d| {
                        d.loc.as_ref().is_some_and(|r| {
                            r.range.start >= range.start && r.range.end <= range.end
                        })
                    })
                    .map(|d| {
                        let db = db.clone();
                        let d = d.clone();
                        tokio::spawn(async move {
                            let t = crate::ast::typ(&db, Arc::new(d.clone()))?;
                            Some(InlayHint {
                                position: d.loc.as_ref().map(|l| l.selection_range.end)?,
                                label: InlayHintLabel::String(format!(": {}", t.id)),
                                kind: Some(InlayHintKind::TYPE),
                                text_edits: None,
                                tooltip: None,
                                padding_left: None,
                                padding_right: None,
                                data: None,
                            })
                        })
                    })
                    .collect::<Vec<_>>()
            } else {
                Vec::default()
            };

            (param_tasks, var_tasks)
        })?;
        drop(state);

        let (params, vars) = futures::future::join(
            async {
                futures::future::join_all(param_tasks)
                    .await
                    .into_iter()
                    .filter_map(std::result::Result::ok)
                    .flatten()
                    .flatten()
            },
            async {
                futures::future::join_all(var_tasks)
                    .await
                    .into_iter()
                    .filter_map(std::result::Result::ok)
                    .flatten()
            },
        )
        .await;

        let mut hints = Vec::new();
        hints.extend(params);
        hints.extend(vars);

        Ok(Some(hints))
    }

    #[instrument]
    async fn references(&self, params: ReferenceParams) -> Result<Option<Vec<Location>>> {
        let uri = Arc::new(params.text_document_position.text_document.uri);
        let position = params.text_document_position.position;

        let include_declaration = params.context.include_declaration;

        let state = self.snapshot().await;
        let Some((decl, decl_node_loc, db)) = state.query(|db| {
            let uri = uri_db(db, Arc::clone(&uri));
            let tree = crate::parse::parse(db, uri);
            let tree = tree.as_ref()?;
            let node = tree.root_node().named_descendant_for_position(position)?;
            let decl = crate::ast::resolve(db, NodeLocation::from_node(uri, node))?;
            let decl_node_loc = decl
                .loc
                .as_ref()
                .map(|l| NodeLocation::from_range(l.uri, l.selection_range));
            Some((decl, decl_node_loc, db.clone()))
        })?
        else {
            return Ok(None);
        };

        let refs = references(db.clone(), Arc::clone(&decl)).await;

        Ok(Some(
            refs.into_iter()
                .filter(|l| include_declaration || Some(l) != decl_node_loc.as_ref())
                .map(|l| Location::new((*l.uri.uri(&db)).clone(), l.range))
                .collect::<Vec<_>>(),
        ))
    }

    #[instrument]
    async fn rename(&self, params: RenameParams) -> Result<Option<WorkspaceEdit>> {
        let uri = Arc::new(params.text_document_position.text_document.uri);
        let position = params.text_document_position.position;

        let state = self.snapshot().await;
        let Some((decl, db)) = state.query(|db| {
            let uri = uri_db(db, Arc::clone(&uri));
            let tree = crate::parse::parse(db, uri);
            let tree = tree.as_ref()?;
            let node = tree.root_node().named_descendant_for_position(position)?;
            let decl = crate::ast::resolve(db, NodeLocation::from_node(uri, node))?;
            Some((decl, db.clone()))
        })?
        else {
            return Ok(None);
        };

        let refs = references(db.clone(), decl).await;

        let new_name = params.new_name;

        let changes = refs
            .into_iter()
            .chunk_by(|r| (*r.uri.uri(&db)).clone())
            .into_iter()
            .map(|(uri, g)| {
                let edits = g
                    // Send edits ordered from the back so we do not invalidate following positions.
                    .sorted_by_key(|l| l.range.start)
                    .rev()
                    .map(|l| TextEdit::new(l.range, new_name.clone()))
                    .collect();
                (uri, edits)
            })
            .collect();

        Ok(Some(WorkspaceEdit::new(changes)))
    }

    async fn semantic_tokens_full(
        &self,
        params: SemanticTokensParams,
    ) -> Result<Option<SemanticTokensResult>> {
        let uri = params.text_document.uri;

        let state = self.snapshot().await;
        let Some(source) = state.query(|db| {
            let uri = uri_db(db, Arc::new(uri));
            crate::source(db, uri)
        })?
        else {
            return Ok(None);
        };

        let legend = semantic_tokens::legend();
        Ok(semantic_tokens::highlight(&source, &legend).map(SemanticTokensResult::Tokens))
    }
}

fn call_context<'a>(
    source: &str,
    position: Position,
    tree: &'a crate::parse::Tree,
) -> Option<(crate::query::Node<'a>, Option<u32>)> {
    let text = source_up_to(source, position);

    // Search backward for the outermost unclosed '('. Skip balanced paren pairs so that
    // nested calls like f(g(a, b), c) resolve to f's '(' not g's.
    let open = text
        .char_indices()
        .rev()
        .scan(0i32, |depth, (i, c)| {
            Some(match c {
                ')' => {
                    *depth += 1;
                    None
                }
                '(' if *depth > 0 => {
                    *depth -= 1;
                    None
                }
                '(' => Some(i),
                _ => None,
            })
        })
        .find_map(|x| x)?;

    // Find the function name: last non-whitespace character before the '('.
    let before = text[..open].trim_end();
    let char_pos = before.char_indices().next_back().map(|(i, _)| i)?;

    // Map byte offset back to line/character for the node lookup.
    let (callee_line, callee_char) = {
        let mut line = 0u32;
        let mut col = 0u32;
        for (i, c) in before.char_indices() {
            if i == char_pos {
                break;
            }
            if c == '\n' {
                line += 1;
                col = 0;
            } else {
                col += 1;
            }
        }
        (line, col)
    };

    let callee = tree
        .root_node()
        .named_descendant_for_position(Position::new(callee_line, callee_char))?;

    // Count top-level commas (depth 1) from the '(' to the cursor.
    let after_open = &text[open..];
    let active_parameter = u32::try_from(
        after_open
            .chars()
            .scan(0i32, |depth, c| {
                Some(match c {
                    '(' => {
                        *depth += 1;
                        false
                    }
                    ')' => {
                        *depth -= 1;
                        false
                    }
                    ',' => *depth == 1,
                    _ => false,
                })
            })
            .filter(|&x| x)
            .count(),
    )
    .ok();

    Some((callee, active_parameter))
}

fn signature_label(
    id: InternedStr,
    signature: &query::Signature,
    tree: &crate::parse::Tree,
    source: &str,
) -> (String, Option<Vec<ParameterInformation>>) {
    let label = format!(
        "{}({})",
        id,
        signature
            .args
            .iter()
            .filter_map(|a| {
                let loc = &a.loc.as_ref()?;
                tree.root_node()
                    .named_descendant_for_point_range(loc.selection_range)?
                    .utf8_text(source.as_bytes())
                    .ok()
            })
            .join(", ")
    );
    let parameters = Some(
        signature
            .args
            .iter()
            .map(|a| ParameterInformation {
                label: ParameterLabel::Simple(a.id.to_string()),
                documentation: None,
            })
            .collect(),
    );
    (label, parameters)
}

fn word_at_position(source: &str, position: Position) -> Option<InternedStr> {
    let line = source.lines().nth(usize::try_from(position.line).ok()?)?;
    let (a, b) = line.split_at(usize::try_from(position.character + 1).ok()?);
    let a = a.split_whitespace().last().unwrap_or_default();
    let b = b.split_whitespace().next().unwrap_or_default();

    Some(format!("{a}{b}").into())
}

fn fuzzy_search_symbol(db: &Database, symbol: &str) -> impl Iterator<Item = (f32, Decl)> {
    let symbol = String::from(symbol);

    let files = db
        .file_list()
        .map_or_else(Arc::default, |fl| fl.files(db))
        .iter()
        .copied()
        .collect_vec();
    files.into_iter().flat_map(move |f| {
        let symbol = symbol.clone();

        let decls = crate::query::decls(db, f).iter().cloned().collect_vec();
        decls.into_iter().filter_map(move |d| {
            let rank = rust_fuzzy_search::fuzzy_compare(&symbol, &d.fqid.to_lowercase());
            if rank > 0.0 { Some((rank, d)) } else { None }
        })
    })
}

fn to_symbol_kind(kind: &DeclKind) -> SymbolKind {
    match kind {
        DeclKind::Global | DeclKind::Variable | DeclKind::Redef | DeclKind::Index(_, _) => {
            SymbolKind::VARIABLE
        }
        DeclKind::Option => SymbolKind::PROPERTY,
        DeclKind::Const => SymbolKind::CONSTANT,
        DeclKind::Enum(_) | DeclKind::RedefEnum(_) => SymbolKind::ENUM,
        DeclKind::Type(_) | DeclKind::RedefRecord(_) => SymbolKind::CLASS,
        DeclKind::FuncDecl(_) | DeclKind::FuncDef(_) => SymbolKind::FUNCTION,
        DeclKind::HookDecl(_) | DeclKind::HookDef(_) => SymbolKind::OPERATOR,
        DeclKind::EventDecl(_) | DeclKind::EventDef(_) => SymbolKind::EVENT,
        DeclKind::Field(_) => SymbolKind::FIELD,
        DeclKind::EnumMember => SymbolKind::ENUM_MEMBER,
        DeclKind::Module => SymbolKind::MODULE,
        DeclKind::Builtin(_) => SymbolKind::KEY,
    }
}

pub async fn run() {
    let (service, socket) = LspService::new(|client| Backend {
        client: Some(client),
        ..Backend::default()
    });

    let stdin = tokio::io::stdin();
    let stdout = tokio::io::stdout();
    Server::new(stdin, stdout, socket).serve(service).await;
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
/// Custom `initializationOptions` clients can send.
pub struct InitializationOptions {
    #[serde(default = "InitializationOptions::_default_inlay_hints_parameters")]
    inlay_hints_parameters: bool,

    #[serde(default = "InitializationOptions::_default_inlay_hints_variables")]
    inlay_hints_variables: bool,

    #[serde(default = "InitializationOptions::_default_references")]
    references: bool,

    #[serde(default = "InitializationOptions::_default_rename")]
    rename: bool,

    #[serde(default = "InitializationOptions::_semantic_highlighting")]
    semantic_highlighting: bool,

    #[serde(default = "InitializationOptions::_debug_ast_nodes")]
    debug_ast_nodes: bool,
}

impl InitializationOptions {
    const fn new() -> Self {
        Self {
            inlay_hints_variables: true,
            inlay_hints_parameters: true,
            references: false,
            rename: false,
            semantic_highlighting: true,
            debug_ast_nodes: false,
        }
    }

    const fn _default_inlay_hints_parameters() -> bool {
        Self::new().inlay_hints_parameters
    }

    const fn _default_inlay_hints_variables() -> bool {
        Self::new().inlay_hints_variables
    }

    const fn _default_references() -> bool {
        Self::new().references
    }

    const fn _default_rename() -> bool {
        Self::new().rename
    }

    const fn _semantic_highlighting() -> bool {
        Self::new().semantic_highlighting
    }

    const fn _debug_ast_nodes() -> bool {
        Self::new().debug_ast_nodes
    }
}

const ERROR_CODE_IS_MISSING: i32 = 1;

/// Extracts all errors in a AST.
fn tree_diagnostics(tree: &query::Node) -> impl Iterator<Item = Diagnostic> {
    tree.errors().map(|err| {
        let code = if err.is_missing() {
            Some(ERROR_CODE_IS_MISSING)
        } else {
            None
        }
        .map(NumberOrString::Number);

        Diagnostic::new(
            err.range(),
            Some(DiagnosticSeverity::WARNING),
            code,
            None,
            err.error().to_string(),
            None,
            None,
        )
    })
}

async fn references(db: Database, decl: Arc<Decl>) -> FxHashSet<NodeLocation> {
    /// Helper to compute all sources reachable from a given file.
    fn all_sources(f: InternedUri, db: &Database) -> FxHashSet<InternedUri> {
        let mut loads: FxHashSet<InternedUri> = FxHashSet::default();
        loads.extend(crate::ast::implicit_loads(db).iter().copied());
        loads.extend(crate::ast::loaded_files(db, f).iter().copied());

        let recursive_loads: FxHashSet<InternedUri> = loads
            .iter()
            .flat_map(|l| {
                crate::ast::loaded_files_recursive(db, *l)
                    .iter()
                    .copied()
                    .collect::<Vec<_>>()
            })
            .collect();
        loads.extend(recursive_loads);

        loads
    }

    let Some(decl_loc) = decl.loc.as_ref() else {
        return FxHashSet::default();
    };
    let decl_uri = decl_loc.uri;

    let locs: Vec<_> = {
        let locs: Vec<_> = db
            .file_list()
            .map_or_else(Arc::default, |fl| fl.files(&db))
            .iter()
            .filter(|f| {
                // If the file we look at does not load the file with the decl, no references to it
                // can exist.
                **f == decl_uri || all_sources(**f, &db).contains(&decl_uri)
            })
            .map(|f| {
                let db = db.clone();
                let decl = Arc::clone(&decl);
                let f = *f;
                tokio::spawn(async move {
                    let f = f;
                    Some(
                        crate::query::ids(&db, f)
                            .iter()
                            .filter_map(|loc| {
                                // Prefilter ids so that they at least somewhere contain the text
                                // of the decl.
                                let uri = loc.uri;
                                let tree = crate::parse::parse(&db, uri)?;
                                let source = crate::source(&db, uri)?;
                                let txt = tree
                                    .root_node()
                                    .named_descendant_for_point_range(loc.range)?
                                    .utf8_text(source.as_bytes())
                                    .ok()?;
                                if !txt.contains(decl.id.as_str()) {
                                    return None;
                                }

                                crate::ast::resolve(&db, *loc).and_then(|resolved| {
                                    if resolved != decl {
                                        return None;
                                    }

                                    Some(*loc)
                                })
                            })
                            .collect::<Vec<_>>(),
                    )
                })
            })
            .collect();
        futures::future::join_all(locs).await
    };

    locs.into_iter()
        .filter_map(std::result::Result::ok)
        .flatten()
        .flatten()
        .collect()
}

mod semantic_tokens {
    use std::sync::LazyLock;

    use itertools::Itertools;
    use tower_lsp_server::{
        jsonrpc::Error,
        ls_types::{
            Position, Range, SemanticToken, SemanticTokenType, SemanticTokens, SemanticTokensLegend,
        },
    };
    use tracing::error;
    use tree_sitter_highlight::{Highlight, HighlightConfiguration, HighlightEvent};

    use crate::lsp::RST_HIGHLIGHT;

    pub(crate) fn legend() -> SemanticTokensLegend {
        let token_types = highlights()
            .iter()
            .unique()
            .map(|hl| SemanticTokenType::from(*hl))
            .collect();

        SemanticTokensLegend {
            token_types,
            ..SemanticTokensLegend::default()
        }
    }

    fn highlights() -> &'static [&'static str] {
        static ALL: LazyLock<Vec<&str>> = LazyLock::new(|| {
            (ZEEK_CONFIG.query.capture_names())
                .iter()
                .chain(BTEST_CONFIG.query.capture_names())
                .chain(PRINTF_CONFIG.query.capture_names())
                .chain(REGEX_CONFIG.query.capture_names())
                .chain(RST_CONFIG.query.capture_names())
                .chain(SH_CONFIG.query.capture_names())
                .copied()
                // tree-sitter-highlight leaks injection queries, remove it.
                .filter(|hl| *hl != "injection.content")
                // LSP does not standardize names with subscopes, preserve only the top-level scope.
                .map(|hl| hl.split_once('.').map_or(hl, |(hl, _)| hl))
                .collect()
        });

        &ALL
    }

    fn highlight_config(lang: &str) -> Option<HighlightConfiguration> {
        let mut config = config(lang)?;
        config.configure(highlights());
        Some(config)
    }

    fn config(lang: &str) -> Option<HighlightConfiguration> {
        match lang {
            BTEST => tree_sitter_highlight::HighlightConfiguration::new(
                tree_sitter::Language::new(tree_sitter_btest::LANGUAGE),
                lang,
                tree_sitter_btest::HIGHLIGHTS_QUERY,
                tree_sitter_btest::INJECTIONS_QUERY,
                "",
            )
            .ok(),
            PRINTF => tree_sitter_highlight::HighlightConfiguration::new(
                tree_sitter::Language::new(tree_sitter_printf::LANGUAGE),
                lang,
                tree_sitter_printf::HIGHLIGHTS_QUERY,
                "",
                "",
            )
            .ok(),
            REGEX => tree_sitter_highlight::HighlightConfiguration::new(
                tree_sitter::Language::new(tree_sitter_regex::LANGUAGE),
                lang,
                tree_sitter_regex::HIGHLIGHTS_QUERY,
                "",
                "",
            )
            .ok(),
            RST => tree_sitter_highlight::HighlightConfiguration::new(
                tree_sitter::Language::new(tree_sitter_rst::LANGUAGE),
                lang,
                RST_HIGHLIGHT,
                "",
                "",
            )
            .ok(),
            SH => tree_sitter_highlight::HighlightConfiguration::new(
                tree_sitter::Language::new(tree_sitter_bash::LANGUAGE),
                lang,
                tree_sitter_bash::HIGHLIGHT_QUERY,
                "",
                "",
            )
            .ok(),
            ZEEK => tree_sitter_highlight::HighlightConfiguration::new(
                tree_sitter_zeek::language_zeek(),
                lang,
                tree_sitter_zeek::HIGHLIGHT_QUERY,
                tree_sitter_zeek::INJECTION_QUERY,
                "",
            )
            .ok(),
            _ => None,
        }
    }

    const BTEST: &str = "btest";
    const PRINTF: &str = "printf";
    const REGEX: &str = "regex";
    const RST: &str = "rst";
    const SH: &str = "sh";
    const ZEEK: &str = "zeek";

    static BTEST_CONFIG: LazyLock<HighlightConfiguration> =
        LazyLock::new(|| config(BTEST).expect("invalid config for 'btest'"));
    static PRINTF_CONFIG: LazyLock<HighlightConfiguration> =
        LazyLock::new(|| config(PRINTF).expect("invalid config for 'printf'"));
    static REGEX_CONFIG: LazyLock<HighlightConfiguration> =
        LazyLock::new(|| config(REGEX).expect("invalid config for 'regex'"));
    static RST_CONFIG: LazyLock<HighlightConfiguration> =
        LazyLock::new(|| config(RST).expect("invalid config for 'rst'"));
    static SH_CONFIG: LazyLock<HighlightConfiguration> =
        LazyLock::new(|| config(SH).expect("invalid config for 'sh'"));
    static ZEEK_CONFIG: LazyLock<HighlightConfiguration> =
        LazyLock::new(|| config(ZEEK).expect("invalid config for 'zeek'"));

    #[allow(clippy::too_many_lines)]
    pub(crate) fn highlight(source: &str, legend: &SemanticTokensLegend) -> Option<SemanticTokens> {
        let line_index = line_index::LineIndex::new(source);

        let mut data = Vec::new();

        let mut labels = Vec::new();

        let btest_config = highlight_config(BTEST)?;
        let printf_config = highlight_config(PRINTF)?;
        let regex_config = highlight_config(REGEX)?;
        let rst_config = highlight_config(RST)?;
        let sh_config = highlight_config(SH)?;
        let zeek_config = highlight_config(ZEEK)?;

        for event in tree_sitter_highlight::Highlighter::new()
            .highlight(
                &zeek_config,
                source.as_bytes(),
                None,
                None,
                |lang| match lang {
                    BTEST => Some(&btest_config),
                    PRINTF => Some(&printf_config),
                    REGEX => Some(&regex_config),
                    RST => Some(&rst_config),
                    SH => Some(&sh_config),
                    _ => {
                        error!("cannot highlight unknown language {lang}");
                        None
                    }
                },
            )
            .map_err(|e| {
                error!("failed to highlight source: {e}");
                Error::internal_error()
            })
            .ok()?
        {
            match event
                .map_err(|e| {
                    error!("failed to highlight event: {e}");
                    Error::internal_error()
                })
                .ok()?
            {
                HighlightEvent::HighlightStart(Highlight(idx)) => {
                    labels.push(idx);
                }
                HighlightEvent::Source { start, end } => {
                    if let Some(idx) = labels.last() {
                        data.push((*idx, (start, end)));
                    }
                }
                HighlightEvent::HighlightEnd => {
                    labels.pop();
                }
            }
        }

        let data: Vec<_> = data
            .into_iter()
            .filter_map(|(ty, range)| {
                let name = highlights().get(ty)?;
                let ty = SemanticTokenType::from(*name);

                // Skip token types we didn't previously advertise.
                let token_type =
                    u32::try_from(legend.token_types.iter().position(|x| *x == ty)?).ok()?;

                Some((token_type, range))
            })
            .sorted_by(|(_, (a, _)), (_, (b, _))| Ord::cmp(&a, &b))
            .filter_map(|(token_type, (start, end))| {
                let range = end - start;
                let start = line_index.line_col(start.try_into().ok()?);
                let end = line_index.line_col(end.try_into().ok()?);

                Some((
                    token_type,
                    (
                        Range::new(
                            Position::new(start.line, start.col),
                            Position::new(end.line, end.col),
                        ),
                        range,
                    ),
                ))
            })
            .collect();

        let mut tokens = Vec::new();
        let mut prev: Option<(u32, Range)> = None;
        for (token_type, (range, length)) in data {
            let token = if let Some((_, prev_range)) = prev {
                let delta_line = range.start.line - prev_range.start.line;
                let delta_start = if delta_line == 0 {
                    range.start.character - prev_range.start.character
                } else {
                    range.start.character
                };
                SemanticToken {
                    delta_line,
                    delta_start,
                    length: length.try_into().ok()?,

                    token_type,
                    ..SemanticToken::default()
                }
            } else {
                SemanticToken {
                    delta_line: range.start.line,
                    delta_start: range.start.character,
                    length: range.end.character - range.start.character,
                    token_type,
                    ..SemanticToken::default()
                }
            };

            tokens.push(token);

            prev = Some((token_type, range));
        }

        Some(SemanticTokens {
            data: tokens,
            ..SemanticTokens::default()
        })
    }

    #[cfg(test)]
    mod test {
        #![allow(clippy::unwrap_used)]

        use crate::test_util::assert_debug_snapshot;
        use tower_lsp_server::ls_types::{Position, SemanticToken, SemanticTokenType};

        use crate::lsp::semantic_tokens::{highlight, legend};

        #[test]
        fn encoding() {
            let legend = legend();
            let highlight = highlight(
                "1;
# foo", &legend,
            )
            .unwrap();

            let mut highlights = Vec::new();
            let mut prev = Position::new(0, 0);
            for SemanticToken {
                delta_line,
                delta_start,
                token_type,
                ..
            } in highlight.data
            {
                let line = prev.line + delta_line;
                let col = if delta_line == 0 {
                    prev.character + delta_start
                } else {
                    delta_start
                };
                let pos = Position::new(line, col);
                prev = pos;

                let token_type = legend
                    .token_types
                    .get(usize::try_from(token_type).unwrap())
                    .unwrap();
                highlights.push((pos, token_type));
            }

            assert_debug_snapshot!(highlights);
        }

        #[test]
        fn injection() {
            fn tokens(source: &str) -> Vec<SemanticTokenType> {
                let legend = legend();

                highlight(source, &legend)
                    .unwrap()
                    .data
                    .into_iter()
                    .map(|hl| {
                        legend
                            .token_types
                            .get(usize::try_from(hl.token_type).unwrap())
                            .unwrap()
                            .clone()
                    })
                    .collect()
            }

            assert_debug_snapshot!(tokens(r#""Foo %s";"#));
            assert_debug_snapshot!(tokens("/1?/;"));
            assert_debug_snapshot!(tokens("# @TEST-EXEC: false"));
            assert_debug_snapshot!(tokens("## ``false``"));
            assert_debug_snapshot!(tokens("##! ``false``"));
            assert_debug_snapshot!(tokens("##< ``false``"));
        }
    }
}

const RST_HIGHLIGHT: &str = "
(literal) @macro

(interpreted_text
  (role) @modifier
) @macro

(directive
  name: (type) @modifier
)";

#[cfg(test)]
pub(crate) mod test {
    #![allow(clippy::unwrap_used)]

    use std::{
        path::{Path, PathBuf},
        sync::Arc,
    };

    use crate::test_util::assert_debug_snapshot;
    use tower_lsp_server::{
        LanguageServer,
        ls_types::{
            ClientCapabilities, CodeActionContext, CodeActionParams, CompletionParams,
            CompletionResponse, DidChangeTextDocumentParams, DocumentSymbolParams,
            DocumentSymbolResponse, FormattingOptions, HoverParams, InlayHintParams,
            PartialResultParams, Position, Range, ReferenceContext, ReferenceParams, RenameParams,
            SemanticTokensParams, TextDocumentContentChangeEvent, TextDocumentIdentifier,
            TextDocumentPositionParams, Uri, VersionedTextDocumentIdentifier,
            WorkDoneProgressParams, WorkspaceSymbolParams,
        },
    };

    use crate::{
        Db,
        lsp::{self, tree_diagnostics},
        zeek,
    };

    use super::{Backend, SourceUpdate};

    #[derive(Default)]
    pub(crate) struct TestDatabase(pub(crate) lsp::Database);

    impl TestDatabase {
        pub(crate) fn add_file(&mut self, uri: Uri, source: impl AsRef<str>) {
            self.0
                .update_sources(&[SourceUpdate::Update(Arc::new(uri), source.as_ref().into())]);
        }

        pub(crate) fn add_prefix<P>(&mut self, prefix: P)
        where
            P: Into<PathBuf>,
        {
            let mut prefixes: Vec<_> = self
                .0
                .workspace_state()
                .map_or_else(Arc::default, |ws| ws.prefixes(&self.0))
                .iter()
                .cloned()
                .collect();
            prefixes.push(prefix.into());
            self.0.set_prefixes(Arc::from(prefixes.clone()));
        }

        pub(crate) fn enable_event_log(&mut self) {
            self.0.enable_event_log();
        }

        pub(crate) fn take_events(&self) -> Vec<String> {
            self.0.take_events()
        }
    }

    pub(crate) fn serve(database: TestDatabase) -> Backend {
        Backend {
            state: tokio::sync::Mutex::new(database.0),
            ..Backend::default()
        }
    }

    #[test]
    fn debug_database() {
        let db = TestDatabase::default();

        assert_eq!(format!("{:?}", db.0), "Database");
    }

    #[tokio::test]
    async fn symbol() {
        let mut db = TestDatabase::default();
        db.add_prefix("/p1");
        db.add_prefix("/p2");
        db.add_file(
            Uri::from_file_path("/p1/a.zeek").unwrap(),
            "module mod_a; global A = 1;",
        );
        db.add_file(
            Uri::from_file_path("/p2/b.zeek").unwrap(),
            "module mod_b; global B = 2;",
        );
        db.add_file(
            Uri::from_file_path("/x/x.zeek").unwrap(),
            "module mod_x; global X = 3;",
        );

        let server = serve(db);

        let query = |q: &str| {
            server.symbol(WorkspaceSymbolParams {
                query: q.to_string(),
                ..WorkspaceSymbolParams::default()
            })
        };

        assert_debug_snapshot!(query("").await);
        assert_debug_snapshot!(query("mod").await);
        assert_debug_snapshot!(query("A").await);
        assert_debug_snapshot!(query("X").await);
        assert_debug_snapshot!(query("F").await);
    }

    #[tokio::test]
    async fn completion() {
        let mut db = TestDatabase::default();
        db.add_prefix("/p1");
        db.add_prefix("/p2");
        db.add_file(
            Uri::from_file_path("/p1/a.zeek").unwrap(),
            "module mod_a; global A = 1;",
        );
        db.add_file(
            Uri::from_file_path("/p2/b.zeek").unwrap(),
            "module mod_b; global B = 2;",
        );

        let uri = Arc::new(Uri::from_file_path("/x/x.zeek").unwrap());
        db.add_file(
            (*uri).clone(),
            "module mod_x;
@load a
@load b
global X = 3;
global mod_x::Z = 3;
global GLOBAL::Y = 3;
",
        );

        let server = serve(db);

        let result = server
            .completion(CompletionParams {
                text_document_position: TextDocumentPositionParams::new(
                    TextDocumentIdentifier::new((*uri).clone()),
                    Position::new(6, 0),
                ),
                partial_result_params: PartialResultParams::default(),
                work_done_progress_params: WorkDoneProgressParams::default(),
                context: None,
            })
            .await;

        // Sort results for debug output diffing.
        let result = if let Ok(Some(CompletionResponse::Array(mut r))) = result {
            r.sort_by(|a, b| a.label.cmp(&b.label));
            r
        } else {
            unreachable!()
        };

        assert_debug_snapshot!(result);
    }

    #[tokio::test]
    async fn hover_variable() {
        let mut db = TestDatabase::default();
        let uri = Uri::from_file_path("/x.zeek").unwrap();
        db.add_file(
            uri.clone(),
            "
type X: record {};
global f: function(): X;
local x = f();
",
        );
        let server = serve(db);

        let params = HoverParams {
            text_document_position_params: TextDocumentPositionParams::new(
                TextDocumentIdentifier::new(uri),
                Position::new(3, 7),
            ),
            work_done_progress_params: WorkDoneProgressParams::default(),
        };

        assert_debug_snapshot!(server.hover(params).await);
    }

    #[tokio::test]
    async fn hover_definition() {
        let mut db = TestDatabase::default();
        let uri = Uri::from_file_path("/x.zeek").unwrap();
        db.add_file(
            uri.clone(),
            "
        export {
        ## Declaration.
        global foo: event();
        }

        ## Definition.
        event foo() {}

        ## Definition.
        event zeek_init() {}

        ## Declaration & definition.
        event bar() {}",
        );

        let prefix = Path::new("/prefix");
        db.add_prefix(prefix.to_str().unwrap());
        db.add_file(
            Uri::from_file_path(prefix.join(zeek::essential_input_files().next().unwrap()))
                .unwrap(),
            "
            ##Declaration.
            global zeek_init: event();",
        );

        let server = serve(db);

        assert_debug_snapshot!(
            server
                .hover(HoverParams {
                    text_document_position_params: TextDocumentPositionParams::new(
                        TextDocumentIdentifier::new(uri.clone()),
                        Position::new(7, 15),
                    ),
                    work_done_progress_params: WorkDoneProgressParams::default(),
                })
                .await
        );

        assert_debug_snapshot!(
            server
                .hover(HoverParams {
                    text_document_position_params: TextDocumentPositionParams::new(
                        TextDocumentIdentifier::new(uri.clone()),
                        Position::new(10, 15),
                    ),
                    work_done_progress_params: WorkDoneProgressParams::default(),
                })
                .await
        );

        assert_debug_snapshot!(
            server
                .hover(HoverParams {
                    text_document_position_params: TextDocumentPositionParams::new(
                        TextDocumentIdentifier::new(uri),
                        Position::new(13, 15),
                    ),
                    work_done_progress_params: WorkDoneProgressParams::default(),
                })
                .await
        );
    }

    #[tokio::test]
    async fn hover_decl_in_func_parameters() {
        let mut db = TestDatabase::default();
        let uri = Uri::from_file_path("/x.zeek").unwrap();
        db.add_file(
            uri.clone(),
            "
type X: record {};
type Y: record {};
function f(x: X, y: Y) {
    y;
}",
        );
        let server = serve(db);

        let params = HoverParams {
            text_document_position_params: TextDocumentPositionParams::new(
                TextDocumentIdentifier::new(uri),
                Position::new(4, 4),
            ),
            work_done_progress_params: WorkDoneProgressParams::default(),
        };

        assert_debug_snapshot!(server.hover(params).await);
    }

    #[tokio::test]
    async fn hover_in_decl_fqid() {
        let mut db = TestDatabase::default();
        let uri = Uri::from_file_path("/x.zeek").unwrap();
        db.add_file(
            uri.clone(),
            "
export { const G = 42; }
module foo;
export { const X = 47; }
const Y = 11;

type R: record {};
global r: R;
        ",
        );
        let server = serve(db);

        assert_debug_snapshot!(
            server
                .hover(HoverParams {
                    text_document_position_params: TextDocumentPositionParams::new(
                        TextDocumentIdentifier::new(uri.clone()),
                        Position::new(1, 15)
                    ),
                    work_done_progress_params: WorkDoneProgressParams::default()
                })
                .await
        );

        assert_debug_snapshot!(
            server
                .hover(HoverParams {
                    text_document_position_params: TextDocumentPositionParams::new(
                        TextDocumentIdentifier::new(uri.clone()),
                        Position::new(3, 15)
                    ),
                    work_done_progress_params: WorkDoneProgressParams::default()
                })
                .await
        );

        assert_debug_snapshot!(
            server
                .hover(HoverParams {
                    text_document_position_params: TextDocumentPositionParams::new(
                        TextDocumentIdentifier::new(uri.clone()),
                        Position::new(4, 6)
                    ),
                    work_done_progress_params: WorkDoneProgressParams::default()
                })
                .await
        );

        assert_debug_snapshot!(
            server
                .hover(HoverParams {
                    text_document_position_params: TextDocumentPositionParams::new(
                        TextDocumentIdentifier::new(uri),
                        Position::new(7, 7)
                    ),
                    work_done_progress_params: WorkDoneProgressParams::default()
                })
                .await
        );
    }

    #[tokio::test]
    async fn hover_zeekygen() {
        let mut db = TestDatabase::default();
        let uri = Uri::from_file_path("/x.zeek").unwrap();
        db.add_file(
            uri.clone(),
            "
            function foo() {}

            ## ``foo``",
        );

        let server = serve(db);

        assert_debug_snapshot!(
            server
                .hover(HoverParams {
                    text_document_position_params: TextDocumentPositionParams::new(
                        TextDocumentIdentifier::new(uri),
                        Position::new(3, 18),
                    ),
                    work_done_progress_params: WorkDoneProgressParams::default(),
                })
                .await
        );
    }

    #[tokio::test]
    async fn hover_record_initializer() {
        let mut db = TestDatabase::default();
        let uri = Uri::from_file_path("/x.zeek").unwrap();
        db.add_file(
            uri.clone(),
            "
            type X: record {
                xa: count;
                xb: count &optional;
                y: count &optional;
            };

            global x1: X = [$xa=123, $xb=456];
            global x2 = X($xa=123, $xb=456);
            global x3: X = record($xa=123, $xb=456);
            x3 = [$xa=123];
            ",
        );

        let server = serve(db);

        assert_debug_snapshot!(
            server
                .hover(HoverParams {
                    text_document_position_params: TextDocumentPositionParams::new(
                        TextDocumentIdentifier::new(uri.clone()),
                        Position::new(7, 30),
                    ),
                    work_done_progress_params: WorkDoneProgressParams::default(),
                })
                .await
        );

        assert_debug_snapshot!(
            server
                .hover(HoverParams {
                    text_document_position_params: TextDocumentPositionParams::new(
                        TextDocumentIdentifier::new(uri.clone()),
                        Position::new(8, 27),
                    ),
                    work_done_progress_params: WorkDoneProgressParams::default(),
                })
                .await
        );

        assert_debug_snapshot!(
            server
                .hover(HoverParams {
                    text_document_position_params: TextDocumentPositionParams::new(
                        TextDocumentIdentifier::new(uri.clone()),
                        Position::new(9, 35),
                    ),
                    work_done_progress_params: WorkDoneProgressParams::default(),
                })
                .await
        );

        assert_debug_snapshot!(
            server
                .hover(HoverParams {
                    text_document_position_params: TextDocumentPositionParams::new(
                        TextDocumentIdentifier::new(uri.clone()),
                        Position::new(10, 19),
                    ),
                    work_done_progress_params: WorkDoneProgressParams::default(),
                })
                .await
        );
    }

    #[tokio::test]
    async fn signature_help() {
        let mut db = TestDatabase::default();
        let uri_x = Uri::from_file_path("/x.zeek").unwrap();
        db.add_file(
            uri_x.clone(),
            "module x;
global f: function(x: count, y: string): string;
local x = f(",
        );
        let uri_y = Uri::from_file_path("/y.zeek").unwrap();
        db.add_file(
            uri_y.clone(),
            "module y;
global f: function(x: count, y: string): string;
local x = f(1,2,3",
        );
        let uri_z = Uri::from_file_path("/z.zeek").unwrap();
        db.add_file(
            uri_z.clone(),
            "module z;
@load ./ext
local x = ext::f(",
        );
        db.add_file(
            Uri::from_file_path("/ext.zeek").unwrap(),
            "module ext;
export {
global f: function(x: count, y: string): string;
}",
        );

        let server = serve(db);

        let params = super::SignatureHelpParams {
            context: None,
            text_document_position_params: TextDocumentPositionParams::new(
                TextDocumentIdentifier::new(uri_x),
                Position::new(2, 12),
            ),
            work_done_progress_params: WorkDoneProgressParams::default(),
        };
        assert_debug_snapshot!(server.signature_help(params).await);

        let params = super::SignatureHelpParams {
            context: None,
            text_document_position_params: TextDocumentPositionParams::new(
                TextDocumentIdentifier::new(uri_y),
                Position::new(2, 16),
            ),
            work_done_progress_params: WorkDoneProgressParams::default(),
        };
        assert_debug_snapshot!(server.signature_help(params).await);

        let params = super::SignatureHelpParams {
            context: None,
            text_document_position_params: TextDocumentPositionParams::new(
                TextDocumentIdentifier::new(uri_z),
                Position::new(2, 17),
            ),
            work_done_progress_params: WorkDoneProgressParams::default(),
        };
        assert_debug_snapshot!(server.signature_help(params).await);
    }

    #[tokio::test]
    async fn signature_help_nested_calls() {
        let mut db = TestDatabase::default();
        let uri = Uri::from_file_path("/x.zeek").unwrap();
        db.add_file(
            uri.clone(),
            "module x;
global g: function(a: count, b: count): count;
global f: function(x: count, y: count): count;
local _ = f(g(1, 2),",
        );
        let server = serve(db);

        // Cursor after the outer comma in f(g(1, 2),: f's active parameter is 1; the comma
        // inside g(...) must not be counted.
        assert_debug_snapshot!(
            server
                .signature_help(super::SignatureHelpParams {
                    context: None,
                    text_document_position_params: TextDocumentPositionParams::new(
                        TextDocumentIdentifier::new(uri.clone()),
                        Position::new(3, 20),
                    ),
                    work_done_progress_params: WorkDoneProgressParams::default(),
                })
                .await
        );
    }

    #[tokio::test]
    async fn signature_help_multiline() {
        let mut db = TestDatabase::default();
        let uri = Uri::from_file_path("/x.zeek").unwrap();
        db.add_file(
            uri.clone(),
            "module x;
global f: function(x: count, y: string): string;
local _ = f(
    1,
    ",
        );
        let server = serve(db);

        // Cursor on the second argument line: active parameter should be 1.
        assert_debug_snapshot!(
            server
                .signature_help(super::SignatureHelpParams {
                    context: None,
                    text_document_position_params: TextDocumentPositionParams::new(
                        TextDocumentIdentifier::new(uri),
                        Position::new(4, 4),
                    ),
                    work_done_progress_params: WorkDoneProgressParams::default(),
                })
                .await
        );
    }

    #[tokio::test]
    async fn goto_declaration() {
        let mut db = TestDatabase::default();
        let uri = Uri::from_file_path("/x.zeek").unwrap();
        db.add_file(
            uri.clone(),
            "module x;
@load events.bif
global yeah: event(f:string);
event yeah(c:count) {}
event zeek_init() {}",
        );

        let uri_evts = Uri::from_file_path("/events.bif.zeek").unwrap();
        db.add_file(uri_evts, "global zeek_init: event();");

        let server = serve(db);

        assert_debug_snapshot!(
            server
                .goto_declaration(super::GotoDefinitionParams {
                    text_document_position_params: TextDocumentPositionParams::new(
                        TextDocumentIdentifier::new(uri.clone()),
                        Position::new(3, 8),
                    ),
                    partial_result_params: PartialResultParams::default(),
                    work_done_progress_params: WorkDoneProgressParams::default(),
                })
                .await
        );

        assert_debug_snapshot!(
            server
                .goto_declaration(super::GotoDefinitionParams {
                    text_document_position_params: TextDocumentPositionParams::new(
                        TextDocumentIdentifier::new(uri),
                        Position::new(4, 8),
                    ),
                    partial_result_params: PartialResultParams::default(),
                    work_done_progress_params: WorkDoneProgressParams::default(),
                })
                .await
        );
    }

    #[tokio::test]
    async fn goto_definition() {
        let mut db = TestDatabase::default();
        let uri = Uri::from_file_path("/x.zeek").unwrap();
        db.add_file(
            uri.clone(),
            "module x;
@load events.bif
global yeah: event(f:string);
event yeah(c:count) {}
event zeek_init() {}",
        );

        let uri_evts = Uri::from_file_path("/events.bif.zeek").unwrap();
        db.add_file(uri_evts, "global zeek_init: event();");

        let server = serve(db);

        assert_debug_snapshot!(
            server
                .goto_definition(super::GotoDefinitionParams {
                    text_document_position_params: TextDocumentPositionParams::new(
                        TextDocumentIdentifier::new(uri.clone()),
                        Position::new(3, 8),
                    ),
                    partial_result_params: PartialResultParams::default(),
                    work_done_progress_params: WorkDoneProgressParams::default(),
                })
                .await
        );

        assert_debug_snapshot!(
            server
                .goto_definition(super::GotoDefinitionParams {
                    text_document_position_params: TextDocumentPositionParams::new(
                        TextDocumentIdentifier::new(uri),
                        Position::new(4, 8),
                    ),
                    partial_result_params: PartialResultParams::default(),
                    work_done_progress_params: WorkDoneProgressParams::default(),
                })
                .await
        );
    }

    #[tokio::test]
    async fn goto_definition_zeekygen() {
        let mut db = TestDatabase::default();
        let uri = Uri::from_file_path("/x.zeek").unwrap();
        db.add_file(
            uri.clone(),
            "
            function foo() {}

            ## ``foo``",
        );

        let server = serve(db);

        assert_debug_snapshot!(
            server
                .goto_definition(super::GotoDefinitionParams {
                    text_document_position_params: TextDocumentPositionParams::new(
                        TextDocumentIdentifier::new(uri.clone()),
                        Position::new(3, 18),
                    ),
                    partial_result_params: PartialResultParams::default(),
                    work_done_progress_params: WorkDoneProgressParams::default(),
                })
                .await
        );
    }

    #[tokio::test]
    async fn goto_implementation() {
        let mut db = TestDatabase::default();
        let uri_evts = Uri::from_file_path("/events.bif.zeek").unwrap();
        db.add_file(
            uri_evts.clone(),
            "export {
global zeek_init: event();",
        );

        let uri_x = Uri::from_file_path("/x.zeek").unwrap();
        db.add_file(
            uri_x.clone(),
            "module x;
@load events.bif
export { global foo: event(); }
event zeek_init() {}
event zeek_init() {}
event foo() {}
event x::foo() {}",
        );

        let server = serve(db);

        assert_debug_snapshot!(
            server
                .goto_implementation(super::GotoImplementationParams {
                    text_document_position_params: TextDocumentPositionParams::new(
                        TextDocumentIdentifier::new(uri_evts),
                        Position::new(1, 11)
                    ),
                    partial_result_params: PartialResultParams::default(),
                    work_done_progress_params: WorkDoneProgressParams::default(),
                })
                .await
        );

        assert_debug_snapshot!(
            server
                .goto_implementation(super::GotoImplementationParams {
                    text_document_position_params: TextDocumentPositionParams::new(
                        TextDocumentIdentifier::new(uri_x),
                        Position::new(2, 17)
                    ),
                    partial_result_params: PartialResultParams::default(),
                    work_done_progress_params: WorkDoneProgressParams::default(),
                })
                .await
        );
    }

    #[ignore = "requires zeek-format"]
    #[tokio::test]
    async fn formatting() {
        use super::DocumentFormattingParams;

        let mut db = TestDatabase::default();
        let uri_ok = Uri::from_file_path("/ok.zeek").unwrap();
        db.add_file(uri_ok.clone(), "event zeek_init(){}");

        let uri_invalid = Uri::from_file_path("/invalid.zeek").unwrap();
        db.add_file(uri_invalid.clone(), "event ssl");

        let server = serve(db);

        assert!(
            server
                .formatting(DocumentFormattingParams {
                    text_document: TextDocumentIdentifier::new(uri_ok),
                    options: FormattingOptions::default(),
                    work_done_progress_params: WorkDoneProgressParams::default(),
                })
                .await
                .is_ok()
        );

        assert_eq!(
            server
                .formatting(DocumentFormattingParams {
                    text_document: TextDocumentIdentifier::new(uri_invalid),
                    options: FormattingOptions::default(),
                    work_done_progress_params: WorkDoneProgressParams::default(),
                })
                .await,
            Ok(None)
        );
    }

    #[ignore = "requires zeek-format"]
    #[tokio::test]
    async fn range_formatting() {
        use super::DocumentRangeFormattingParams;

        let mut db = TestDatabase::default();
        let uri_ok = Uri::from_file_path("/ok.zeek").unwrap();
        db.add_file(uri_ok.clone(), "module foo ;\n\nevent zeek_init(){}");

        let uri_invalid = Uri::from_file_path("/invalid.zeek").unwrap();
        db.add_file(uri_invalid.clone(), "event ssl");

        let server = serve(db);

        assert!(
            server
                .range_formatting(DocumentRangeFormattingParams {
                    text_document: TextDocumentIdentifier::new(uri_ok),
                    options: FormattingOptions::default(),
                    range: Range::new(Position::new(0, 0), Position::new(1, 1)),
                    work_done_progress_params: WorkDoneProgressParams::default(),
                })
                .await
                .is_ok()
        );

        assert_eq!(
            server
                .range_formatting(DocumentRangeFormattingParams {
                    text_document: TextDocumentIdentifier::new(uri_invalid),
                    options: FormattingOptions::default(),
                    range: Range::new(Position::new(0, 0), Position::new(1, 1)),
                    work_done_progress_params: WorkDoneProgressParams::default(),
                })
                .await,
            Ok(None)
        );
    }

    #[tokio::test]
    async fn document_symbol() {
        let mut db = TestDatabase::default();

        let uri_unknown = Uri::from_file_path("/unknown.zeek").unwrap();
        let uri = Uri::from_file_path("/x.zeek").unwrap();

        db.add_file(
            uri.clone(),
            "
            global x = 42;

            module foo;
            global y = 4711;

            module bar;
            global z = 1;

            module foo;
            global w = 2;
            ",
        );
        let server = serve(db);

        // Nothing reported for unknown files.
        assert_eq!(
            Ok(Some(DocumentSymbolResponse::Nested(vec![]))),
            server
                .document_symbol(DocumentSymbolParams {
                    text_document: TextDocumentIdentifier::new(uri_unknown),
                    work_done_progress_params: WorkDoneProgressParams::default(),
                    partial_result_params: PartialResultParams::default(),
                })
                .await
        );

        // Valid response for known file.
        assert_debug_snapshot!(
            server
                .document_symbol(DocumentSymbolParams {
                    text_document: TextDocumentIdentifier::new(uri),
                    work_done_progress_params: WorkDoneProgressParams::default(),
                    partial_result_params: PartialResultParams::default(),
                })
                .await
        );
    }

    #[tokio::test]
    async fn code_action() {
        let mut db = TestDatabase::default();
        let uri = Arc::new(Uri::from_file_path("/x.zeek").unwrap());

        let source = "global x = 42";
        db.add_file((*uri).clone(), source);
        let uri = crate::uri_db(&db.0, uri);

        let context = crate::parse::parse(&db.0, uri)
            .map(|t| CodeActionContext {
                diagnostics: tree_diagnostics(&t.root_node()).collect(),
                ..CodeActionContext::default()
            })
            .unwrap();

        let text_document_uri = (*uri.uri(&db.0)).clone();
        let server = serve(db);

        assert_debug_snapshot!(
            server
                .code_action(CodeActionParams {
                    text_document: TextDocumentIdentifier::new(text_document_uri),
                    range: Range::new(Position::new(0, 1), Position::new(0, 2)),
                    context,
                    work_done_progress_params: WorkDoneProgressParams::default(),
                    partial_result_params: PartialResultParams::default(),
                })
                .await
        );
    }

    #[tokio::test]
    async fn inlay_hint_function_params() {
        let mut db = TestDatabase::default();
        let uri = Arc::new(Uri::from_file_path("/x.zeek").unwrap());

        let source = r#"
        function f(x: count, y: string) {}
        f(123, "abc");

        function g(x: count): count { return x; }
        g(1) + g(1);
        global x: count;
        g(x); # No hint here.
        g(x + 1); # Hint here.
        "#;

        db.add_file((*uri).clone(), source);

        let server = serve(db);

        assert_debug_snapshot!(
            server
                .inlay_hint(InlayHintParams {
                    text_document: TextDocumentIdentifier::new((*uri).clone()),
                    range: Range::new(Position::new(0, 0), Position::new(u32::MAX, 0)),
                    work_done_progress_params: WorkDoneProgressParams::default(),
                })
                .await
        );
    }

    #[tokio::test]
    async fn inlay_hint_decls() {
        let mut db = TestDatabase::default();
        let uri = Arc::new(Uri::from_file_path("/x.zeek").unwrap());

        let source = r"
const x: count = 0;
global x: count = 0;
option x: bool = T;

const x = 0;
global x = 0;
option x = T;
        ";

        db.add_file((*uri).clone(), source);

        let server = serve(db);

        assert_debug_snapshot!(
            server
                .inlay_hint(InlayHintParams {
                    text_document: TextDocumentIdentifier::new((*uri).clone()),
                    range: Range::new(Position::new(5, 0), Position::new(7, 0)),
                    work_done_progress_params: WorkDoneProgressParams::default(),
                })
                .await
        );
    }

    #[tokio::test]
    async fn inlay_hint_client_config() {
        let default = lsp::InitializationOptions::new();
        let opts = vec![
            lsp::InitializationOptions {
                inlay_hints_variables: false,
                inlay_hints_parameters: false,
                ..default
            },
            lsp::InitializationOptions {
                inlay_hints_variables: true,
                inlay_hints_parameters: false,
                ..default
            },
            lsp::InitializationOptions {
                inlay_hints_variables: false,
                inlay_hints_parameters: true,
                ..default
            },
            lsp::InitializationOptions {
                inlay_hints_variables: true,
                inlay_hints_parameters: true,
                ..default
            },
        ];

        for options in opts {
            let mut db = TestDatabase::default();
            let uri = Arc::new(Uri::from_file_path("/x.zeek").unwrap());
            db.0.set_initialization_options(options);

            let source = "
global f: function(x: count);
f(1);
const x = 1;
        ";

            db.add_file((*uri).clone(), source);

            let server = serve(db);

            assert_debug_snapshot!(
                server
                    .inlay_hint(InlayHintParams {
                        text_document: TextDocumentIdentifier::new((*uri).clone()),
                        range: Range::new(Position::new(0, 0), Position::new(5, 0)),
                        work_done_progress_params: WorkDoneProgressParams::default(),
                    })
                    .await
            );
        }
    }

    #[test]
    fn deserialize_initialization_options() {
        use lsp::InitializationOptions;
        use serde_json::json;

        assert_eq!(
            InitializationOptions::new(),
            InitializationOptions {
                inlay_hints_variables: true,
                inlay_hints_parameters: true,
                references: false,
                rename: false,
                semantic_highlighting: true,
                debug_ast_nodes: false,
            }
        );

        assert_eq!(
            serde_json::from_value::<InitializationOptions>(json!({})).unwrap(),
            InitializationOptions::new()
        );

        assert_eq!(
            serde_json::from_value::<InitializationOptions>(
                json!({"inlay_hints_parameters": false})
            )
            .unwrap(),
            InitializationOptions {
                inlay_hints_parameters: false,
                ..InitializationOptions::new()
            }
        );

        assert_eq!(
            serde_json::from_value::<InitializationOptions>(
                json!({"inlay_hints_variables": false})
            )
            .unwrap(),
            InitializationOptions {
                inlay_hints_variables: false,
                ..InitializationOptions::new()
            }
        );

        assert_eq!(
            serde_json::from_value::<InitializationOptions>(json!({"references": true})).unwrap(),
            InitializationOptions {
                references: true,
                ..InitializationOptions::new()
            }
        );

        assert_eq!(
            serde_json::from_value::<InitializationOptions>(json!({"rename": true})).unwrap(),
            InitializationOptions {
                rename: true,
                ..InitializationOptions::new()
            }
        );

        assert_eq!(
            serde_json::from_value::<InitializationOptions>(json!({"semantic_highlighting": true}))
                .unwrap(),
            InitializationOptions {
                semantic_highlighting: true,
                ..InitializationOptions::new()
            }
        );

        assert_eq!(
            serde_json::from_value::<InitializationOptions>(json!({"debug_ast_nodes": true}))
                .unwrap(),
            InitializationOptions {
                debug_ast_nodes: true,
                ..InitializationOptions::new()
            }
        );
    }

    #[tokio::test]
    async fn references() {
        let mut db = TestDatabase::default();
        let uri = Arc::new(Uri::from_file_path("/x.zeek").unwrap());

        let source = r#"
@load ./strings
module foo;
export {
const x = 123;
}
const y = x;
const z = x;
levenshtein_distance("", "");
            "#;

        db.add_file((*uri).clone(), source);
        db.add_file(
            Uri::from_file_path("/strings.zeek").unwrap(),
            "function levenshtein_distance(a: string, b: string): count { return 0; }",
        );

        let server = serve(db);

        assert_debug_snapshot!(
            server
                .references(ReferenceParams {
                    text_document_position: TextDocumentPositionParams::new(
                        TextDocumentIdentifier::new((*uri).clone()),
                        Position::new(8, 1), // On `levenshtein_distance`.
                    ),
                    work_done_progress_params: WorkDoneProgressParams::default(),
                    partial_result_params: PartialResultParams::default(),
                    context: ReferenceContext {
                        include_declaration: true,
                    },
                })
                .await
        );

        assert_debug_snapshot!(
            server
                .references(ReferenceParams {
                    text_document_position: TextDocumentPositionParams::new(
                        TextDocumentIdentifier::new((*uri).clone()),
                        Position::new(7, 6), // On `z`.
                    ),
                    work_done_progress_params: WorkDoneProgressParams::default(),
                    partial_result_params: PartialResultParams::default(),
                    context: ReferenceContext {
                        include_declaration: true,
                    },
                })
                .await
        );

        assert_debug_snapshot!(
            server
                .references(ReferenceParams {
                    text_document_position: TextDocumentPositionParams::new(
                        TextDocumentIdentifier::new((*uri).clone()),
                        Position::new(4, 6), // On first `x`.
                    ),
                    work_done_progress_params: WorkDoneProgressParams::default(),
                    partial_result_params: PartialResultParams::default(),
                    context: ReferenceContext {
                        include_declaration: true,
                    },
                })
                .await
        );

        // With include_declaration: false the declaration site of `x` must be absent.
        assert_debug_snapshot!(
            server
                .references(ReferenceParams {
                    text_document_position: TextDocumentPositionParams::new(
                        TextDocumentIdentifier::new((*uri).clone()),
                        Position::new(4, 6), // On first `x`.
                    ),
                    work_done_progress_params: WorkDoneProgressParams::default(),
                    partial_result_params: PartialResultParams::default(),
                    context: ReferenceContext {
                        include_declaration: false,
                    },
                })
                .await
        );
    }

    #[tokio::test]
    async fn rename() {
        let mut db = TestDatabase::default();
        let uri = Arc::new(Uri::from_file_path("/x.zeek").unwrap());

        let source = r"
@load ./strings
module foo;
export {
const x = 123;
}
const y = x;
const z = x;
            ";

        db.add_file((*uri).clone(), source);
        db.add_file(
            Uri::from_file_path("/strings.zeek").unwrap(),
            "function levenshtein_distance(a: string, b: string): count { return 0; }",
        );

        let server = serve(db);

        assert_debug_snapshot!(
            server
                .rename(RenameParams {
                    text_document_position: TextDocumentPositionParams::new(
                        TextDocumentIdentifier::new((*uri).clone()),
                        Position::new(7, 10),
                    ),
                    new_name: "ABC".into(),
                    work_done_progress_params: WorkDoneProgressParams::default(),
                })
                .await
        );
    }

    #[tokio::test]
    async fn semantic_tokens_full() {
        let mut db = TestDatabase::default();
        let uri = Uri::from_file_path("/x.zeek").unwrap();

        let source = r"
        # foo
        function foo() {}
        function bar() {} function baz() {}
        ";

        db.add_file(uri.clone(), source);
        db.0.set_capabilities(Arc::new(ClientCapabilities::default()));

        let server = serve(db);

        assert_debug_snapshot!(
            server
                .semantic_tokens_full(SemanticTokensParams {
                    text_document: TextDocumentIdentifier::new(uri),
                    work_done_progress_params: WorkDoneProgressParams::default(),
                    partial_result_params: PartialResultParams::default(),
                })
                .await
        );
    }

    #[test]
    fn incremental_unrelated_file_not_reexecuted() {
        let mut db = TestDatabase::default();
        let a = Arc::new(Uri::from_file_path("/a.zeek").unwrap());
        let b = Arc::new(Uri::from_file_path("/b.zeek").unwrap());
        db.add_file((*a).clone(), "global A: count;");
        db.add_file((*b).clone(), "global B: count;");
        let a = crate::uri_db(&db.0, a);
        let b = crate::uri_db(&db.0, b);

        // Prime Salsa's memo cache.
        let _ = crate::parse::parse(&db.0, b);
        let _ = crate::query::decls(&db.0, b);

        db.enable_event_log();
        db.add_file((*a.uri(&db.0)).clone(), "global A: string;");

        let _ = crate::parse::parse(&db.0, b);
        let _ = crate::query::decls(&db.0, b);

        let events = db.take_events();
        assert!(
            events.iter().all(|e| !e.contains("/b.zeek")),
            "modifying /a.zeek should not re-execute queries for /b.zeek, got: {events:?}"
        );
    }

    #[test]
    fn incremental_changed_file_reexecuted() {
        let mut db = TestDatabase::default();
        let a = Arc::new(Uri::from_file_path("/a.zeek").unwrap());
        db.add_file((*a).clone(), "global A: count;");
        let a = crate::uri_db(&db.0, a);

        // Prime Salsa's memo cache.
        let _ = crate::query::decls(&db.0, a);

        db.enable_event_log();
        db.add_file((*a.uri(&db.0)).clone(), "global A: string;");
        let _ = crate::query::decls(&db.0, a);

        let events = db.take_events();
        assert!(
            !events.is_empty(),
            "modifying /a.zeek should re-execute queries for it, got: {events:?}"
        );
    }

    #[test]
    fn incremental_loaded_file_change_invalidates_resolver() {
        let mut db = TestDatabase::default();
        let a = Arc::new(Uri::from_file_path("/a.zeek").unwrap());
        let b = Arc::new(Uri::from_file_path("/b.zeek").unwrap());
        db.add_file((*b).clone(), "module b; export { global VAL: count; }");
        db.add_file(
            (*a).clone(),
            "@load ./b
b::VAL;",
        );
        let a = crate::uri_db(&db.0, a);
        let b = crate::uri_db(&db.0, b);

        // Prime Salsa's memo cache.
        let _ = crate::query::decls(&db.0, b);
        let _ = crate::query::decls(&db.0, a);

        db.enable_event_log();
        db.add_file(
            (*b.uri(&db.0)).clone(),
            "module b; export { global VAL: string; }",
        );
        let _ = crate::query::decls(&db.0, b);
        let _ = crate::query::decls(&db.0, a);

        let events = db.take_events();
        assert!(
            !events.is_empty(),
            "modifying a @loaded file should trigger re-execution, got: {events:?}"
        );
    }

    // Each file's source is now a separate salsa input, so adding a new file does not
    // invalidate queries for existing files.
    #[test]
    fn incremental_new_file_does_not_invalidate_existing() {
        let mut db = TestDatabase::default();
        let a = Arc::new(Uri::from_file_path("/a.zeek").unwrap());
        let b = Arc::new(Uri::from_file_path("/b.zeek").unwrap());
        db.add_file((*a).clone(), "global A: count;");
        let a = crate::uri_db(&db.0, a);

        // Prime Salsa's memo cache.
        let _ = crate::parse::parse(&db.0, a);
        let _ = crate::query::decls(&db.0, a);

        db.enable_event_log();
        db.add_file((*b).clone(), "global B: count;");
        let _ = crate::parse::parse(&db.0, a);
        let _ = crate::query::decls(&db.0, a);

        let events = db.take_events();
        assert!(
            events.iter().all(|e| !e.contains("/a.zeek")),
            "adding /b.zeek should not re-execute queries for /a.zeek, got: {events:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_did_change_and_hover() {
        let mut db = TestDatabase::default();
        let uri = Uri::from_file_path("/x.zeek").unwrap();
        db.add_file(uri.clone(), "global x: count;");
        let server = Arc::new(serve(db));

        let hover_params = HoverParams {
            text_document_position_params: TextDocumentPositionParams::new(
                TextDocumentIdentifier::new(uri.clone()),
                Position::new(0, 7),
            ),
            work_done_progress_params: WorkDoneProgressParams::default(),
        };
        let change_params = DidChangeTextDocumentParams {
            text_document: VersionedTextDocumentIdentifier { uri, version: 1 },
            content_changes: vec![TextDocumentContentChangeEvent {
                range: None,
                range_length: None,
                text: "global x: string;".into(),
            }],
        };

        let s1 = Arc::clone(&server);
        let s2 = Arc::clone(&server);
        let ((), hover) = tokio::join!(
            async move { s1.did_change(change_params).await },
            async move { s2.hover(hover_params).await },
        );

        // Either result (pre- or post-change type) is valid; cancellation via
        // content_modified is also acceptable when the mutation wins the race.
        match hover {
            Ok(_) => {}
            Err(e) => assert_eq!(
                e.code,
                tower_lsp_server::jsonrpc::ErrorCode::ContentModified
            ),
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn mutation_during_background_queries() {
        let mut db = TestDatabase::default();
        for i in 0..50 {
            db.add_file(
                Uri::from_file_path(format!("/f{i}.zeek")).unwrap(),
                format!("module F{i};\nexport {{ global x{i}: count; }}\n"),
            );
        }

        let lock = Arc::new(tokio::sync::RwLock::new(()));
        let files: Vec<_> =
            db.0.file_list()
                .unwrap()
                .files(&db.0)
                .iter()
                .copied()
                .collect();

        let tasks: Vec<_> = files
            .iter()
            .map(|&f| {
                let db = db.0.clone();
                let guard = Arc::clone(&lock).try_read_owned().ok();
                tokio::spawn(async move {
                    let _guard = guard;
                    let _x = crate::query::decls(&db, f);
                    let _x = crate::ast::loaded_files(&db, f);
                })
            })
            .collect();

        let _exclusive = lock.write().await;
        db.0.update_sources(&[super::SourceUpdate::Update(
            Arc::new(Uri::from_file_path("/f0.zeek").unwrap()),
            "module F0_modified;\n".into(),
        )]);

        for task in tasks {
            // Tasks may complete normally or be cancelled by Salsa when the
            // mutation invalidates their snapshot; both outcomes are valid.
            let _ = task.await;
        }
    }
}
