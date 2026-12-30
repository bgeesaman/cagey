import Foundation
import SQLite3

private let SQLITE_TRANSIENT_DESTRUCTOR = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

public final class SQLiteReader: Sendable {
    public let dbPath: String

    public init(dbPath: String) {
        self.dbPath = dbPath
    }

    private func withReadOnlyDB<T>(_ body: (OpaquePointer) -> T) -> T? {
        guard FileManager.default.fileExists(atPath: dbPath) else {
            return nil
        }
        var db: OpaquePointer?
        let flags = SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX
        let rc = sqlite3_open_v2(dbPath, &db, flags, nil)
        guard rc == SQLITE_OK, let handle = db else {
            if let handle = db {
                sqlite3_close_v2(handle)
            }
            return nil
        }
        sqlite3_busy_timeout(handle, 3000)
        defer {
            sqlite3_close_v2(handle)
        }
        return body(handle)
    }

    public func fetchSessions(limit: Int = 100, onlyWithEntries: Bool = true) -> [SessionRow] {
        withReadOnlyDB { db in
            let sql = """
            SELECT s.session_key, s.harness, s.conversation_id, s.parent_conversation_id,
                   s.title, s.auto_summary, s.custom_label, s.workspace_path, s.workspace_id, s.model_name,
                   s.first_seen_at, s.last_seen_at,
                   (SELECT COUNT(*) FROM tool_calls tc WHERE tc.session_key = s.session_key OR (s.conversation_id IS NOT NULL AND s.conversation_id != '' AND tc.conversation_id = s.conversation_id)),
                   (SELECT COUNT(*) FROM tool_calls tc WHERE (tc.session_key = s.session_key OR (s.conversation_id IS NOT NULL AND s.conversation_id != '' AND tc.conversation_id = s.conversation_id)) AND tc.host_exec = 1),
                   (SELECT COUNT(*) FROM requests r WHERE r.session_key = s.session_key OR (s.conversation_id IS NOT NULL AND s.conversation_id != '' AND r.conversation_id = s.conversation_id)),
                   (SELECT COUNT(*) FROM requests r WHERE (r.session_key = s.session_key OR (s.conversation_id IS NOT NULL AND s.conversation_id != '' AND r.conversation_id = s.conversation_id)) AND r.decision = 'deny'),
                   (SELECT COUNT(*) FROM ssh_events se WHERE se.session_key = s.session_key OR (s.conversation_id IS NOT NULL AND s.conversation_id != '' AND se.conversation_id = s.conversation_id)),
                   (SELECT COUNT(*) FROM security_alerts sa WHERE sa.session_key = s.session_key OR (s.conversation_id IS NOT NULL AND s.conversation_id != '' AND sa.conversation_id = s.conversation_id))
            FROM sessions s
            ORDER BY s.last_seen_at DESC
            LIMIT ?;
            """
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let st = stmt else {
                return []
            }
            defer { sqlite3_finalize(st) }
            sqlite3_bind_int(st, 1, Int32(max(limit, 300)))

            var scannedRows: [SessionRow] = []
            while sqlite3_step(st) == SQLITE_ROW {
                let parentId = colString(st, 3)
                scannedRows.append(SessionRow(
                    sessionKey: colString(st, 0) ?? "",
                    harness: colString(st, 1) ?? "agy",
                    conversationId: colString(st, 2),
                    parentConversationId: parentId,
                    title: colString(st, 4),
                    autoSummary: colString(st, 5),
                    customLabel: colString(st, 6),
                    workspacePath: colString(st, 7),
                    workspaceId: colString(st, 8),
                    modelName: colString(st, 9),
                    firstSeenAt: colString(st, 10) ?? "",
                    lastSeenAt: colString(st, 11) ?? "",
                    toolCallCount: Int(sqlite3_column_int64(st, 12)),
                    hostExecCount: Int(sqlite3_column_int64(st, 13)),
                    requestCount: Int(sqlite3_column_int64(st, 14)),
                    deniedCount: Int(sqlite3_column_int64(st, 15)),
                    sshEventCount: Int(sqlite3_column_int64(st, 16)),
                    alertCount: Int(sqlite3_column_int64(st, 17)),
                    isSubagentChild: !(parentId ?? "").isEmpty
                ))
            }

            let rawRows: [SessionRow]
            if onlyWithEntries {
                var activeParentIds: Set<String> = []
                for r in scannedRows where r.totalEventCount > 0 {
                    if let pid = r.parentConversationId, !pid.isEmpty {
                        activeParentIds.insert(pid)
                    }
                }
                rawRows = Array(scannedRows.filter { r in
                    if r.totalEventCount > 0 {
                        return true
                    }
                    if let cid = r.conversationId, !cid.isEmpty, activeParentIds.contains(cid) {
                        return true
                    }
                    return false
                }.prefix(limit))
            } else {
                rawRows = Array(scannedRows.prefix(limit))
            }

            var childrenByParent: [String: [SessionRow]] = [:]
            var knownConvIds: Set<String> = []
            for r in rawRows {
                if let cid = r.conversationId, !cid.isEmpty {
                    knownConvIds.insert(cid)
                }
            }
            var topLevel: [SessionRow] = []
            for r in rawRows {
                if let pid = r.parentConversationId, !pid.isEmpty, knownConvIds.contains(pid) {
                    childrenByParent[pid, default: []].append(r)
                } else {
                    topLevel.append(r)
                }
            }
            var ordered: [SessionRow] = []
            for parent in topLevel {
                ordered.append(parent)
                if let cid = parent.conversationId, let kids = childrenByParent[cid] {
                    ordered.append(contentsOf: kids)
                }
            }
            return ordered
        } ?? []
    }

    public func fetchRequests(
        sessionKey: String?,
        searchQuery: String = "",
        methodFilter: String = "ALL",
        decisionFilter: String = "ALL",
        limit: Int = 300
    ) -> [RequestRow] {
        withReadOnlyDB { db in
            var conds: [String] = []
            var binds: [String] = []

            appendSessionFilter(sessionKey: sessionKey, conds: &conds, binds: &binds)
            if methodFilter != "ALL" && !methodFilter.isEmpty {
                conds.append("method = ?")
                binds.append(methodFilter)
            }
            if decisionFilter == "ALLOWED" {
                conds.append("decision IN ('allow', 'passthrough')")
            } else if decisionFilter == "BLOCKED" {
                conds.append("decision = 'deny'")
            }
            let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
            if !q.isEmpty {
                conds.append("(host LIKE ? OR path LIKE ? OR workspace_path LIKE ? OR exe_path LIKE ? OR conversation_id LIKE ? OR tool_call_id LIKE ? OR COALESCE(credential_binding, '') LIKE ?)")
                let pat = "%\(q)%"
                for _ in 0..<7 { binds.append(pat) }
            }

            let whereClause = conds.isEmpty ? "" : "WHERE " + conds.joined(separator: " AND ")
            let sql = """
            SELECT id, timestamp, session_key, tool_call_id, harness, conversation_id, workspace_path,
                   pid, ppid, exe_path, argv_json, cwd,
                   scheme, method, host, port, path,
                   req_headers_json, req_body, req_size_bytes, req_body_truncated, req_body_omitted,
                   credential_hashes, credential_binding, decision, decision_source, matched_rule_id, status_code,
                   resp_headers_json, resp_body, resp_size_bytes, resp_body_truncated, resp_body_omitted,
                   duration_ms, error_text
            FROM requests
            \(whereClause)
            ORDER BY id DESC
            LIMIT ?;
            """
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let st = stmt else {
                return []
            }
            defer { sqlite3_finalize(st) }

            for (idx, val) in binds.enumerated() {
                bindText(st, Int32(idx + 1), val)
            }
            sqlite3_bind_int(st, Int32(binds.count + 1), Int32(limit))

            var rows: [RequestRow] = []
            while sqlite3_step(st) == SQLITE_ROW {
                rows.append(scanRequest(st))
            }
            return rows
        } ?? []
    }

    public func fetchToolCalls(
        sessionKey: String?,
        searchQuery: String = "",
        decisionFilter: String = "ALL",
        limit: Int = 300
    ) -> [ToolCallRow] {
        withReadOnlyDB { db in
            var conds: [String] = []
            var binds: [String] = []

            appendSessionFilter(sessionKey: sessionKey, conds: &conds, binds: &binds)
            if decisionFilter == "BLOCKED" {
                conds.append("(status IN ('denied', 'error') OR hook_decision IN ('deny', 'force_ask', 'ask') OR host_exec = 1)")
            } else if decisionFilter == "ALLOWED" {
                conds.append("hook_decision IN ('allow', 'rewrite')")
            }

            let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
            if !q.isEmpty {
                conds.append("(tool_name LIKE ? OR COALESCE(target_summary, '') LIKE ? OR COALESCE(workspace_path, '') LIKE ? OR COALESCE(conversation_id, '') LIKE ? OR tool_call_id LIKE ?)")
                let pat = "%\(q)%"
                for _ in 0..<5 { binds.append(pat) }
            }

            let whereClause = conds.isEmpty ? "" : "WHERE " + conds.joined(separator: " AND ")
            let sql = """
            SELECT tool_call_id, session_key, harness, conversation_id, workspace_path, cwd,
                   step_idx, model_name, user_prompt_preview, started_at, ended_at, duration_ms,
                   tool_name, host_exec, bypass_stripped, target_summary, args_json, hook_decision, hook_reason,
                   status, error_text
            FROM tool_calls
            \(whereClause)
            ORDER BY started_at DESC
            LIMIT ?;
            """
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let st = stmt else {
                return []
            }
            defer { sqlite3_finalize(st) }

            for (idx, val) in binds.enumerated() {
                bindText(st, Int32(idx + 1), val)
            }
            sqlite3_bind_int(st, Int32(binds.count + 1), Int32(limit))

            var rows: [ToolCallRow] = []
            while sqlite3_step(st) == SQLITE_ROW {
                rows.append(scanToolCall(st))
            }
            return rows
        } ?? []
    }

    public func fetchSSHEvents(
        sessionKey: String?,
        searchQuery: String = "",
        decisionFilter: String = "ALL",
        limit: Int = 200
    ) -> [SSHEventRow] {
        withReadOnlyDB { db in
            var conds: [String] = []
            var binds: [String] = []

            appendSessionFilter(sessionKey: sessionKey, conds: &conds, binds: &binds)
            if decisionFilter == "BLOCKED" {
                conds.append("decision = 'deny'")
            } else if decisionFilter == "ALLOWED" {
                conds.append("decision = 'allow'")
            }
            let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
            if !q.isEmpty {
                conds.append("(kind LIKE ? OR COALESCE(remote_host, '') LIKE ? OR COALESCE(key_fingerprint, '') LIKE ? OR COALESCE(reason, '') LIKE ?)")
                let pat = "%\(q)%"
                for _ in 0..<4 { binds.append(pat) }
            }

            let whereClause = conds.isEmpty ? "" : "WHERE " + conds.joined(separator: " AND ")
            let sql = """
            SELECT id, timestamp, session_key, tool_call_id, harness, conversation_id, workspace_path,
                   kind, key_fingerprint, namespace, remote_host, remote_port, decision, reason, duration_ms
            FROM ssh_events
            \(whereClause)
            ORDER BY id DESC
            LIMIT ?;
            """
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let st = stmt else {
                return []
            }
            defer { sqlite3_finalize(st) }

            for (idx, val) in binds.enumerated() {
                bindText(st, Int32(idx + 1), val)
            }
            sqlite3_bind_int(st, Int32(binds.count + 1), Int32(limit))

            var out: [SSHEventRow] = []
            while sqlite3_step(st) == SQLITE_ROW {
                out.append(SSHEventRow(
                    id: sqlite3_column_int64(st, 0),
                    timestamp: colString(st, 1) ?? "",
                    sessionKey: colString(st, 2) ?? "",
                    toolCallId: colString(st, 3),
                    harness: colString(st, 4) ?? "agy",
                    conversationId: colString(st, 5),
                    workspacePath: colString(st, 6),
                    kind: colString(st, 7) ?? "git-sign",
                    keyFingerprint: colString(st, 8),
                    namespace: colString(st, 9),
                    remoteHost: colString(st, 10),
                    remotePort: colInt(st, 11),
                    decision: colString(st, 12) ?? "allow",
                    reason: colString(st, 13),
                    durationMs: sqlite3_column_int64(st, 14)
                ))
            }
            return out
        } ?? []
    }

    public func fetchSecurityAlerts(
        sessionKey: String?,
        searchQuery: String = "",
        limit: Int = 200
    ) -> [SecurityAlertRow] {
        withReadOnlyDB { db in
            var conds: [String] = []
            var binds: [String] = []

            appendSessionFilter(sessionKey: sessionKey, conds: &conds, binds: &binds)
            let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
            if !q.isEmpty {
                conds.append("(summary LIKE ? OR COALESCE(target_host, '') LIKE ? OR COALESCE(binding_id, '') LIKE ? OR kind LIKE ?)")
                let pat = "%\(q)%"
                for _ in 0..<4 { binds.append(pat) }
            }

            let whereClause = conds.isEmpty ? "" : "WHERE " + conds.joined(separator: " AND ")
            let sql = """
            SELECT id, timestamp, severity, kind, session_key, tool_call_id, harness, conversation_id,
                   workspace_path, binding_id, target_host, summary, detail_json
            FROM security_alerts
            \(whereClause)
            ORDER BY id DESC
            LIMIT ?;
            """
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let st = stmt else {
                return []
            }
            defer { sqlite3_finalize(st) }

            for (idx, val) in binds.enumerated() {
                bindText(st, Int32(idx + 1), val)
            }
            sqlite3_bind_int(st, Int32(binds.count + 1), Int32(limit))

            var out: [SecurityAlertRow] = []
            while sqlite3_step(st) == SQLITE_ROW {
                out.append(SecurityAlertRow(
                    id: sqlite3_column_int64(st, 0),
                    timestamp: colString(st, 1) ?? "",
                    severity: colString(st, 2) ?? "CRITICAL",
                    kind: colString(st, 3) ?? "exfiltration_attempt",
                    sessionKey: colString(st, 4) ?? "",
                    toolCallId: colString(st, 5),
                    harness: colString(st, 6) ?? "agy",
                    conversationId: colString(st, 7),
                    workspacePath: colString(st, 8),
                    bindingId: colString(st, 9),
                    targetHost: colString(st, 10),
                    summary: colString(st, 11) ?? "",
                    detailJson: colString(st, 12)
                ))
            }
            return out
        } ?? []
    }

    public func fetchTimeline(
        sessionKey: String?,
        searchQuery: String = "",
        methodFilter: String = "ALL",
        decisionFilter: String = "ALL",
        limit: Int = 350
    ) -> [TimelineRow] {
        let requests = fetchRequests(
            sessionKey: sessionKey,
            searchQuery: searchQuery,
            methodFilter: methodFilter,
            decisionFilter: decisionFilter,
            limit: limit
        )
        let toolCalls: [ToolCallRow]
        let sshEvents: [SSHEventRow]
        let alerts: [SecurityAlertRow]

        if methodFilter != "ALL" {
            toolCalls = []
            sshEvents = []
            alerts = []
        } else {
            toolCalls = fetchToolCalls(
                sessionKey: sessionKey,
                searchQuery: searchQuery,
                decisionFilter: decisionFilter,
                limit: limit
            )
            sshEvents = fetchSSHEvents(
                sessionKey: sessionKey,
                searchQuery: searchQuery,
                decisionFilter: decisionFilter,
                limit: limit
            )
            alerts = fetchSecurityAlerts(
                sessionKey: sessionKey,
                searchQuery: searchQuery,
                limit: limit
            )
        }

        let tcIds = Set(toolCalls.map { $0.toolCallId })
        var childRowsByTool: [String: [TimelineRow]] = [:]
        var standaloneItems: [(timestamp: String, row: TimelineRow)] = []

        for al in alerts.reversed() {
            if let tid = al.toolCallId, !tid.isEmpty, tcIds.contains(tid) {
                childRowsByTool[tid, default: []].append(.securityAlert(al, linkedToTool: true))
            } else {
                standaloneItems.append((al.timestamp, .securityAlert(al, linkedToTool: false)))
            }
        }
        for rq in requests.reversed() {
            if let tid = rq.toolCallId, !tid.isEmpty, tcIds.contains(tid) {
                childRowsByTool[tid, default: []].append(.httpRequest(rq, linkedToTool: true))
            } else {
                standaloneItems.append((rq.timestamp, .httpRequest(rq, linkedToTool: false)))
            }
        }
        for se in sshEvents.reversed() {
            if let tid = se.toolCallId, !tid.isEmpty, tcIds.contains(tid) {
                childRowsByTool[tid, default: []].append(.sshEvent(se, linkedToTool: true))
            } else {
                standaloneItems.append((se.timestamp, .sshEvent(se, linkedToTool: false)))
            }
        }

        struct GroupItem {
            let timestamp: String
            let rows: [TimelineRow]
        }

        var groups: [GroupItem] = []
        for tc in toolCalls {
            var bundle: [TimelineRow] = [.toolCall(tc)]
            if let kids = childRowsByTool[tc.toolCallId] {
                let sortedKids = kids.sorted { $0.timestamp < $1.timestamp }
                bundle.append(contentsOf: sortedKids)
            }
            groups.append(GroupItem(timestamp: tc.startedAt, rows: bundle))
        }
        for item in standaloneItems {
            groups.append(GroupItem(timestamp: item.timestamp, rows: [item.row]))
        }

        groups.sort { $0.timestamp > $1.timestamp }
        var flattened: [TimelineRow] = []
        for g in groups {
            flattened.append(contentsOf: g.rows)
            if flattened.count >= limit {
                break
            }
        }
        return flattened
    }

    public func fetchRuleProposals() -> [RuleProposalRow] {
        withReadOnlyDB { db in
            let sql = """
            SELECT id, created_at, status, proposed_by, rationale, rule_yaml, reviewed_at,
                   proposal_kind, target_rule_id, workspace_path
            FROM rule_proposals
            ORDER BY CASE WHEN status = 'pending' THEN 0 ELSE 1 END, created_at DESC
            LIMIT 100;
            """
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let st = stmt else {
                return []
            }
            defer { sqlite3_finalize(st) }

            var out: [RuleProposalRow] = []
            while sqlite3_step(st) == SQLITE_ROW {
                let kind = colString(st, 7) ?? "add"
                let targetId = colString(st, 8)
                out.append(RuleProposalRow(
                    id: colString(st, 0) ?? "",
                    createdAt: colString(st, 1) ?? "",
                    status: colString(st, 2) ?? "pending",
                    proposedBy: colString(st, 3) ?? "mcp",
                    proposalKind: kind.isEmpty ? "add" : kind,
                    targetRuleId: (targetId?.isEmpty == true) ? nil : targetId,
                    workspacePath: colString(st, 9),
                    rationale: colString(st, 4) ?? "",
                    ruleYaml: colString(st, 5) ?? "",
                    reviewedAt: colString(st, 6)
                ))
            }
            return out
        } ?? []
    }

    public func fetchRecentBlockedHosts(limit: Int = 6) -> [BlockedHostStat] {
        withReadOnlyDB { db in
            let sql = """
            SELECT host, COUNT(*) AS cnt
            FROM requests
            WHERE decision = 'deny'
            GROUP BY host
            ORDER BY MAX(id) DESC
            LIMIT ?;
            """
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let st = stmt else {
                return []
            }
            defer { sqlite3_finalize(st) }
            sqlite3_bind_int(st, 1, Int32(limit))

            var out: [BlockedHostStat] = []
            while sqlite3_step(st) == SQLITE_ROW {
                if let h = colString(st, 0), !h.isEmpty {
                    out.append(BlockedHostStat(host: h, count: Int(sqlite3_column_int64(st, 1))))
                }
            }
            return out
        } ?? []
    }

    public func fetchToolCallByID(_ toolCallId: String) -> ToolCallRow? {
        let tid = toolCallId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !tid.isEmpty else { return nil }
        return withReadOnlyDB { db in
            let sql = """
            SELECT tool_call_id, session_key, harness, conversation_id, workspace_path, cwd,
                   step_idx, model_name, user_prompt_preview, started_at, ended_at, duration_ms,
                   tool_name, host_exec, bypass_stripped, target_summary, args_json, hook_decision, hook_reason,
                   status, error_text
            FROM tool_calls
            WHERE tool_call_id = ?
            LIMIT 1;
            """
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let st = stmt else {
                return nil
            }
            defer { sqlite3_finalize(st) }
            bindText(st, 1, tid)
            if sqlite3_step(st) == SQLITE_ROW {
                return scanToolCall(st)
            }
            return nil
        } ?? nil
    }

    public func fetchRequestsForRule(ruleId: String, limit: Int = 10) -> (recent: [RequestRow], earliestToolCallId: String?) {
        let rid = ruleId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !rid.isEmpty else { return ([], nil) }
        return withReadOnlyDB { db in
            let sql = """
            SELECT id, timestamp, session_key, tool_call_id, harness, conversation_id, workspace_path,
                   pid, ppid, exe_path, argv_json, cwd,
                   scheme, method, host, port, path,
                   req_headers_json, req_body, req_size_bytes, req_body_truncated, req_body_omitted,
                   credential_hashes, credential_binding, decision, decision_source, matched_rule_id, status_code,
                   resp_headers_json, resp_body, resp_size_bytes, resp_body_truncated, resp_body_omitted,
                   duration_ms, error_text
            FROM requests
            WHERE matched_rule_id = ?
            ORDER BY id DESC
            LIMIT ?;
            """
            var stmt: OpaquePointer?
            var recent: [RequestRow] = []
            if sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let st = stmt {
                bindText(st, 1, rid)
                sqlite3_bind_int(st, 2, Int32(limit))
                while sqlite3_step(st) == SQLITE_ROW {
                    recent.append(scanRequest(st))
                }
                sqlite3_finalize(st)
            }

            var earliestTC: String? = nil
            let firstSQL = """
            SELECT tool_call_id FROM requests
            WHERE matched_rule_id = ? AND tool_call_id IS NOT NULL AND tool_call_id != ''
            ORDER BY id ASC LIMIT 1;
            """
            var stFirst: OpaquePointer?
            if sqlite3_prepare_v2(db, firstSQL, -1, &stFirst, nil) == SQLITE_OK, let sf = stFirst {
                bindText(sf, 1, rid)
                if sqlite3_step(sf) == SQLITE_ROW {
                    earliestTC = colString(sf, 0)
                }
                sqlite3_finalize(sf)
            }
            return (recent, earliestTC)
        } ?? ([], nil)
    }

    public func fetchRequestsForCredentialBinding(bindingLabel: String, limit: Int = 10) -> [RequestRow] {
        let lbl = bindingLabel.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !lbl.isEmpty else { return [] }
        return withReadOnlyDB { db in
            let sql = """
            SELECT id, timestamp, session_key, tool_call_id, harness, conversation_id, workspace_path,
                   pid, ppid, exe_path, argv_json, cwd,
                   scheme, method, host, port, path,
                   req_headers_json, req_body, req_size_bytes, req_body_truncated, req_body_omitted,
                   credential_hashes, credential_binding, decision, decision_source, matched_rule_id, status_code,
                   resp_headers_json, resp_body, resp_size_bytes, resp_body_truncated, resp_body_omitted,
                   duration_ms, error_text
            FROM requests
            WHERE credential_binding = ?
            ORDER BY id DESC
            LIMIT ?;
            """
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let st = stmt else {
                return []
            }
            defer { sqlite3_finalize(st) }
            bindText(st, 1, lbl)
            sqlite3_bind_int(st, 2, Int32(limit))
            var rows: [RequestRow] = []
            while sqlite3_step(st) == SQLITE_ROW {
                rows.append(scanRequest(st))
            }
            return rows
        } ?? []
    }

    /// Best-effort SQLite lookup to locate the originating `request_*` tool call for grants created before explicit `sourceToolCallId` tracking.
    public func findOriginatingRequestToolCall(
        workspacePath: String,
        sessionKey: String?,
        toolKeywords: [String],
        targetNeedle: String?
    ) -> ToolCallRow? {
        guard !toolKeywords.isEmpty else { return nil }
        let ws = (workspacePath as NSString).standardizingPath
        let needle = (targetNeedle ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

        return withReadOnlyDB { db in
            var toolOrs: [String] = []
            var binds: [String] = []
            for kw in toolKeywords {
                let low = kw.lowercased()
                toolOrs.append("(LOWER(tool_name) LIKE ? OR (LOWER(tool_name) = 'call_mcp_tool' AND LOWER(COALESCE(args_json, '')) LIKE ?))")
                let pat = "%\(low)%"
                binds.append(pat)
                binds.append(pat)
            }

            var conds: [String] = ["(" + toolOrs.joined(separator: " OR ") + ")"]
            if !ws.isEmpty {
                conds.append("(workspace_path = ? OR cwd = ?)")
                binds.append(ws)
                binds.append(ws)
            }
            if !needle.isEmpty {
                conds.append("(LOWER(COALESCE(target_summary, '')) LIKE ? OR LOWER(COALESCE(args_json, '')) LIKE ?)")
                let npat = "%\(needle)%"
                binds.append(npat)
                binds.append(npat)
            }

            let sql = """
            SELECT tool_call_id, session_key, harness, conversation_id, workspace_path, cwd,
                   step_idx, model_name, user_prompt_preview, started_at, ended_at, duration_ms,
                   tool_name, host_exec, bypass_stripped, target_summary, args_json, hook_decision, hook_reason,
                   status, error_text
            FROM tool_calls
            WHERE \(conds.joined(separator: " AND "))
            ORDER BY started_at DESC
            LIMIT 25;
            """
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let st = stmt else {
                return nil
            }
            defer { sqlite3_finalize(st) }
            for (idx, val) in binds.enumerated() {
                bindText(st, Int32(idx + 1), val)
            }

            var candidates: [ToolCallRow] = []
            while sqlite3_step(st) == SQLITE_ROW {
                candidates.append(scanToolCall(st))
            }
            if let sk = sessionKey?.trimmingCharacters(in: .whitespacesAndNewlines), !sk.isEmpty {
                if let exactSess = candidates.first(where: { $0.sessionKey == sk }) {
                    return exactSess
                }
            }
            return candidates.first
        } ?? nil
    }

    private func appendSessionFilter(sessionKey: String?, conds: inout [String], binds: inout [String]) {
        guard let sk = sessionKey, !sk.isEmpty else { return }
        let extractedConv = Self.extractConversationID(fromSessionKey: sk)
        conds.append("(session_key = ? OR conversation_id = ?)")
        binds.append(sk)
        binds.append(extractedConv.isEmpty ? sk : extractedConv)
    }

    private func scanRequest(_ st: OpaquePointer) -> RequestRow {
        RequestRow(
            id: sqlite3_column_int64(st, 0),
            timestamp: colString(st, 1) ?? "",
            sessionKey: colString(st, 2) ?? "",
            toolCallId: colString(st, 3),
            harness: colString(st, 4) ?? "agy",
            conversationId: colString(st, 5),
            workspacePath: colString(st, 6),
            pid: colInt(st, 7),
            ppid: colInt(st, 8),
            exePath: colString(st, 9),
            argvJson: colString(st, 10),
            cwd: colString(st, 11),
            scheme: colString(st, 12) ?? "https",
            method: colString(st, 13) ?? "GET",
            host: colString(st, 14) ?? "",
            port: colInt(st, 15) ?? 443,
            path: colString(st, 16) ?? "/",
            reqHeadersJson: colString(st, 17),
            reqBody: colString(st, 18),
            reqSizeBytes: sqlite3_column_int64(st, 19),
            reqBodyTruncated: sqlite3_column_int(st, 20) != 0,
            reqBodyOmitted: colString(st, 21),
            credentialHashesJson: colString(st, 22) ?? "[]",
            credentialBinding: colString(st, 23),
            decision: colString(st, 24) ?? "deny",
            decisionSource: colString(st, 25) ?? "",
            matchedRuleId: colString(st, 26),
            statusCode: colInt(st, 27),
            respHeadersJson: colString(st, 28),
            respBody: colString(st, 29),
            respSizeBytes: sqlite3_column_int64(st, 30),
            respBodyTruncated: sqlite3_column_int(st, 31) != 0,
            respBodyOmitted: colString(st, 32),
            durationMs: sqlite3_column_int64(st, 33),
            errorText: colString(st, 34)
        )
    }

    private func scanToolCall(_ st: OpaquePointer) -> ToolCallRow {
        ToolCallRow(
            toolCallId: colString(st, 0) ?? "",
            sessionKey: colString(st, 1) ?? "",
            harness: colString(st, 2) ?? "agy",
            conversationId: colString(st, 3),
            workspacePath: colString(st, 4),
            cwd: colString(st, 5),
            stepIdx: colInt(st, 6),
            modelName: colString(st, 7),
            userPromptPreview: colString(st, 8),
            startedAt: colString(st, 9) ?? "",
            endedAt: colString(st, 10),
            durationMs: colInt64(st, 11),
            toolName: colString(st, 12) ?? "",
            hostExec: sqlite3_column_int(st, 13) != 0,
            bypassStripped: sqlite3_column_int(st, 14) != 0,
            targetSummary: colString(st, 15),
            argsJson: colString(st, 16),
            hookDecision: colString(st, 17) ?? "allow",
            hookReason: colString(st, 18),
            status: colString(st, 19) ?? "running",
            errorText: colString(st, 20)
        )
    }

    private static func extractConversationID(fromSessionKey sk: String) -> String {
        if let range = sk.range(of: ":conv:") {
            return String(sk[range.upperBound...])
        }
        return ""
    }

    private func bindText(_ st: OpaquePointer, _ index: Int32, _ value: String) {
        sqlite3_bind_text(st, index, value, -1, SQLITE_TRANSIENT_DESTRUCTOR)
    }

    private func colString(_ st: OpaquePointer, _ index: Int32) -> String? {
        guard sqlite3_column_type(st, index) != SQLITE_NULL,
              let ptr = sqlite3_column_text(st, index)
        else {
            return nil
        }
        return String(cString: ptr)
    }

    private func colInt(_ st: OpaquePointer, _ index: Int32) -> Int? {
        guard sqlite3_column_type(st, index) != SQLITE_NULL else {
            return nil
        }
        return Int(sqlite3_column_int64(st, index))
    }

    private func colInt64(_ st: OpaquePointer, _ index: Int32) -> Int64? {
        guard sqlite3_column_type(st, index) != SQLITE_NULL else {
            return nil
        }
        return sqlite3_column_int64(st, index)
    }
}
