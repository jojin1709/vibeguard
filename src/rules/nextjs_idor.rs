use crate::rules::{line_snippet, Confidence, FileContext, Finding, Rule, Severity};
use tree_sitter::{Node, Parser};

pub struct NextjsIdorRule;

const HTTP_METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE"];

const AUTH_IDENTIFIERS: &[&str] = &[
    "getserversession",
    "getsession",
    "currentuser",
    "requireauth",
    "verifytoken",
    "getauth",
    "getuser",
    "isauthenticated",
    "authorize",
    "constructevent",
    "withauth",
    "authmiddleware",
    "session",
    "req.user",
    "request.user",
    "ctx.user",
    "auth(",
    "jwt.verify",
    "x-api-key",
    "authorization",
];

const DB_INDICATORS: &[&str] = &[
    "prisma",
    "supabase",
    "findunique",
    "findfirst",
    "findbyid",
    "findone",
    "findmany",
    ".from(",
    ".select(",
    ".update(",
    ".delete(",
    ".eq(",
    "db.",
    "mongoose",
    "drizzle",
];

impl Rule for NextjsIdorRule {
    fn id(&self) -> &'static str {
        "VG003"
    }

    fn name(&self) -> &'static str {
        "Potential Missing Authorization / IDOR in API Handler"
    }

    fn description(&self) -> &'static str {
        "Uses Tree-sitter AST analysis to detect Next.js or Express API handlers that look up records by params/id without an apparent session or auth check."
    }

    fn default_severity(&self) -> Severity {
        Severity::High
    }

    fn check_file(&self, ctx: &FileContext) -> Vec<Finding> {
        let ext = ctx.extension();
        if !matches!(ext.as_str(), "ts" | "tsx" | "js" | "jsx" | "mts" | "mjs") {
            return Vec::new();
        }

        let path_lower = ctx.relative_path.to_ascii_lowercase();
        let is_api_path = path_lower.contains("/api/")
            || path_lower.starts_with("api/")
            || path_lower.contains("routes/")
            || path_lower.ends_with("route.ts")
            || path_lower.ends_with("route.js")
            || path_lower.ends_with("route.mts")
            || path_lower.ends_with("route.mjs");

        let looks_like_express = ctx.content.contains("app.get(")
            || ctx.content.contains("app.post(")
            || ctx.content.contains("app.put(")
            || ctx.content.contains("app.patch(")
            || ctx.content.contains("app.delete(")
            || ctx.content.contains("router.get(")
            || ctx.content.contains("router.post(")
            || ctx.content.contains("router.put(")
            || ctx.content.contains("router.patch(")
            || ctx.content.contains("router.delete(");

        if !is_api_path && !looks_like_express {
            return Vec::new();
        }

        let mut parser = Parser::new();
        let language = if ext == "tsx" || ext == "jsx" {
            tree_sitter_typescript::LANGUAGE_TSX.into()
        } else {
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()
        };

        if parser.set_language(&language).is_err() {
            return Vec::new();
        }

        let Some(tree) = parser.parse(&ctx.content, None) else {
            return Vec::new();
        };

        let source = ctx.content.as_bytes();
        let mut handler_nodes: Vec<(Node, String)> = Vec::new();
        collect_handlers(tree.root_node(), source, &mut handler_nodes);

        let file_lower = ctx.content.to_ascii_lowercase();
        let file_has_any_auth = AUTH_IDENTIFIERS.iter().any(|pat| file_lower.contains(pat));

        let mut findings = Vec::new();
        for (node, handler_name) in handler_nodes {
            let text = node_text(node, source);
            let lower = text.to_ascii_lowercase();

            let uses_param_id = has_param_or_id_access(node, source, &lower);
            if !uses_param_id {
                continue;
            }

            let has_auth = AUTH_IDENTIFIERS.iter().any(|pat| lower.contains(pat));
            if has_auth {
                continue;
            }

            let has_db = DB_INDICATORS.iter().any(|pat| lower.contains(pat));
            let obvious_unprotected_lookup = has_db
                && !file_has_any_auth
                && (lower.contains("params.id") || lower.contains("req.params.id"))
                && (lower.contains("findunique")
                    || lower.contains("findbyid")
                    || lower.contains("findone")
                    || lower.contains(".eq(")
                    || lower.contains("where:"));

            let confidence = if obvious_unprotected_lookup {
                Confidence::Medium
            } else {
                Confidence::Low
            };
            let severity = if obvious_unprotected_lookup {
                Severity::High
            } else {
                Severity::Medium
            };

            let line_num = node.start_position().row + 1;
            findings.push(Finding {
                rule_id: self.id().to_string(),
                title: format!("API handler `{}` accesses record by ID without auth check", handler_name),
                severity,
                confidence,
                file: ctx.relative_path.clone(),
                line: line_num,
                snippet: line_snippet(&ctx.content, line_num),
                plain_english: format!(
                    "The `{}` endpoint reads an `id` or `params` value from the request without checking who is logged in. Any user can change the ID in the URL to view, modify, or delete someone else's data (IDOR).",
                    handler_name
                ),
                fix_snippet: "// Verify the authenticated user and check ownership before returning data:\nconst session = await getServerSession(authOptions);\nif (!session?.user?.id) {\n  return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });\n}\n// Scope query to session.user.id: where: { id: params.id, userId: session.user.id }".to_string(),
                ai_prompt: format!(
                    "Review `{}` around line {} (`{}`): add server-side authentication verification (e.g., `getServerSession` or `supabase.auth.getUser()`), return 401 if unauthenticated, and enforce ownership (`userId === session.user.id`) on the database query.",
                    ctx.relative_path, line_num, handler_name
                ),
            });
        }

        findings
    }
}

fn node_text<'a>(node: Node<'a>, source: &'a [u8]) -> &'a str {
    node.utf8_text(source).unwrap_or("")
}

fn collect_handlers<'a>(node: Node<'a>, source: &'a [u8], out: &mut Vec<(Node<'a>, String)>) {
    match node.kind() {
        "function_declaration" => {
            if let Some(name_node) = node.child_by_field_name("name") {
                let name = node_text(name_node, source);
                if HTTP_METHODS.contains(&name) || name == "handler" {
                    out.push((node, name.to_string()));
                    return;
                }
            }
        }
        "variable_declarator" => {
            if let Some(name_node) = node.child_by_field_name("name") {
                let name = node_text(name_node, source);
                if HTTP_METHODS.contains(&name) {
                    if let Some(val) = node.child_by_field_name("value") {
                        if matches!(val.kind(), "arrow_function" | "function_expression") {
                            out.push((val, name.to_string()));
                            return;
                        }
                    }
                }
            }
        }
        "call_expression" => {
            if let Some(func) = node.child_by_field_name("function") {
                let callee = node_text(func, source);
                let is_route_call = [".get", ".post", ".put", ".patch", ".delete"]
                    .iter()
                    .any(|m| callee.ends_with(m));

                if is_route_call {
                    if let Some(args) = node.child_by_field_name("arguments") {
                        let mut cursor = args.walk();
                        for child in args.named_children(&mut cursor) {
                            if matches!(child.kind(), "arrow_function" | "function_expression") {
                                out.push((child, callee.to_string()));
                            }
                        }
                    }
                    return;
                }
            }
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        collect_handlers(child, source, out);
    }
}

fn has_param_or_id_access(node: Node, source: &[u8], lower_text: &str) -> bool {
    if lower_text.contains("params.id")
        || lower_text.contains("req.params")
        || lower_text.contains("request.params")
        || lower_text.contains("req.query.id")
        || lower_text.contains("searchparams.get")
    {
        return true;
    }

    // Check AST for destructured `{ params }` or `params` identifier
    let mut stack = vec![node];
    while let Some(curr) = stack.pop() {
        if curr.kind() == "identifier" || curr.kind() == "shorthand_property_identifier_pattern" {
            let ident = node_text(curr, source);
            if ident == "params" {
                return true;
            }
        }
        let mut cursor = curr.walk();
        for child in curr.named_children(&mut cursor) {
            stack.push(child);
        }
    }

    false
}
