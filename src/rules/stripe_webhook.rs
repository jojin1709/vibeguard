use crate::rules::{line_snippet, Confidence, FileContext, Finding, Rule, Severity};

pub struct StripeWebhookRule;

impl Rule for StripeWebhookRule {
    fn id(&self) -> &'static str {
        "VG007"
    }

    fn name(&self) -> &'static str {
        "Stripe Webhook Missing Signature Verification"
    }

    fn description(&self) -> &'static str {
        "Detects Stripe webhook route handlers that do not verify the request signature with stripe.webhooks.constructEvent."
    }

    fn default_severity(&self) -> Severity {
        Severity::Critical
    }

    fn check_file(&self, ctx: &FileContext) -> Vec<Finding> {
        let ext = ctx.extension();
        if !matches!(
            ext.as_str(),
            "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" | "mts"
        ) {
            return Vec::new();
        }

        let path_lower = ctx.relative_path.to_ascii_lowercase();
        let content_lower = ctx.content.to_ascii_lowercase();

        let is_webhook_file = path_lower.contains("webhook")
            || (path_lower.contains("stripe") && path_lower.contains("api"));
        let mentions_stripe_events = content_lower.contains("stripe")
            && (content_lower.contains("checkout.session.completed")
                || content_lower.contains("payment_intent")
                || content_lower.contains("invoice.paid")
                || content_lower.contains("customer.subscription")
                || content_lower.contains("stripe-signature")
                || path_lower.contains("webhook"));

        if !is_webhook_file && !mentions_stripe_events {
            return Vec::new();
        }

        // Check if it looks like a request handler
        let is_handler = content_lower.contains("export async function post")
            || content_lower.contains("export function post")
            || content_lower.contains("app.post(")
            || content_lower.contains("router.post(")
            || content_lower.contains("req.body")
            || content_lower.contains("request.json")
            || content_lower.contains("request.text");

        if !is_handler {
            return Vec::new();
        }

        if ctx.content.contains("constructEvent") || ctx.content.contains("constructEventAsync") {
            return Vec::new();
        }

        // Find the most relevant line (POST handler or req.json/req.body)
        let line_num = ctx
            .content
            .lines()
            .enumerate()
            .find(|(_, l)| {
                let ll = l.to_ascii_lowercase();
                ll.contains("function post")
                    || ll.contains(".post(")
                    || ll.contains("request.json")
                    || ll.contains("req.body")
            })
            .map(|(i, _)| i + 1)
            .unwrap_or(1);

        vec![Finding {
            rule_id: self.id().to_string(),
            title: "Stripe webhook handler missing `constructEvent` signature verification".to_string(),
            severity: Severity::Critical,
            confidence: Confidence::High,
            file: ctx.relative_path.clone(),
            line: line_num,
            snippet: line_snippet(&ctx.content, line_num),
            plain_english: "Without verifying the `stripe-signature` header using `stripe.webhooks.constructEvent()`, anyone on the internet can send a fake POST request claiming they paid and unlock premium features or credits for free.".to_string(),
            fix_snippet: "const body = await req.text();\nconst sig = req.headers.get('stripe-signature')!;\nconst event = stripe.webhooks.constructEvent(body, sig, process.env.STRIPE_WEBHOOK_SECRET!);".to_string(),
            ai_prompt: format!(
                "In `{}`, verify the Stripe webhook signature before processing events: read the raw request body (`await req.text()`), extract the `stripe-signature` header, and call `stripe.webhooks.constructEvent(body, sig, process.env.STRIPE_WEBHOOK_SECRET!)` inside a try/catch returning 400 on failure.",
                ctx.relative_path
            ),
        }]
    }
}
