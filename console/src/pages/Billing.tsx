import { useState, type ReactNode } from "react";
import { billingSource, llmAccess } from "../lib/labels";
import { Badge, Card, ErrorBox, Loading, Meter, PageHead } from "../components/ui";
import { dateTime } from "../lib/format";
import { useApi, useAuth } from "../lib/hooks";

interface PlanInfo {
  id: string; name: string; nodes_limit: number | null; retention_days: number | null;
  llm_advisor_allowed: boolean; llm_access: "none" | "own_key" | "included"; support: string; self_serve: boolean;
  price_cents_month: number; price_cents_year: number;
}

interface BillingStatus {
  plan: PlanInfo;
  source: "nexora" | "community";
  linked: boolean;
  manage_url: string;
  subscription: { status: string; current_period_end: number | null } | null;
  usage: { nodes: number; retention_days: number; llm_calls: number; llm_budget: number | null };
  plans: PlanInfo[];
}

const usd = (cents: number) => `$${(cents / 100).toLocaleString("en-US")}`;
const SALES = "mailto:hello@onenexora.com?subject=";

export function Billing() {
  const { can } = useAuth();
  const [interval, setInterval] = useState<"month" | "year">("month");
  const { data: b, error } = useApi<BillingStatus>("/billing");
  const admin = can("settings:manage");

  if (error) return <ErrorBox error={error} />;
  if (!b) return <Loading />;
  const { plan, usage } = b;
  const nodeShare = plan.nodes_limit ? usage.nodes / plan.nodes_limit : 0;

  return (
    <>
      <PageHead title="Billing" desc={`Your NeuraWall plan, what it includes and how much of it you use. Plans for every NEXORA product are bought in the NEXORA Console. ${b.linked ? "This installation belongs to a NEXORA organisation and pulls its plan from there." : "This installation is not linked to a NEXORA organisation, so it runs on Community."}`} />
      <div className="grid halves">
        <Card title={<div className="row"><h2>Current plan</h2><Badge kind="active">{plan.name}</Badge>
          <span className="faint">{billingSource(b.source, b.linked)}</span></div>}>
          <dl className="kv">
            <dt>Enforcement nodes</dt>
            <dd>
              <div className="row" style={{ flexWrap: "nowrap" }}>
                <div style={{ flex: 1, minWidth: 120 }}><Meter value={nodeShare} warn={nodeShare >= 1} label="Enforcement nodes used" /></div>
                <span className="mono">{usage.nodes} / {plan.nodes_limit ?? "∞"}</span>
              </div>
            </dd>
            <dt>Flow retention</dt><dd className="mono">{usage.retention_days} days</dd>
            <dt>Claude AI advisor</dt>
            <dd>
              {plan.llm_access === "none" && "Offline advisor only"}
              {plan.llm_access === "own_key" && <>Your own Anthropic key <span className="faint">(billed by Anthropic; {usage.llm_calls.toLocaleString()} calls this month)</span></>}
              {plan.llm_access === "included" && usage.llm_budget !== null && (
                <div className="row" style={{ flexWrap: "nowrap" }}>
                  <div style={{ flex: 1, minWidth: 120 }}><Meter value={usage.llm_calls / usage.llm_budget} warn={usage.llm_calls >= usage.llm_budget} label="Claude calls used this month" /></div>
                  <span className="mono">{usage.llm_calls.toLocaleString()} / {usage.llm_budget.toLocaleString()} calls this month</span>
                </div>
              )}
              {plan.llm_access === "included" && usage.llm_budget !== null && usage.llm_calls >= usage.llm_budget && (
                <div className="faint">Budget used. The offline advisor answers until the month ends (UTC).</div>
              )}
            </dd>
            <dt>Support</dt><dd>{plan.support}</dd>
            {b.subscription && <>
              <dt>Subscription</dt><dd><Badge kind={b.subscription.status === "active" ? "active" : "revoked"}>{b.subscription.status}</Badge></dd>
              <dt>Renews</dt><dd>{dateTime(b.subscription.current_period_end)}</dd>
            </>}
          </dl>
          <div className="row" style={{ marginTop: 14 }}>
            <a className="btn" href={b.manage_url} target="_blank" rel="noopener noreferrer">{b.linked ? "Manage plan in NEXORA" : "Buy a plan in NEXORA"}</a>
            <span className="faint">Plan changes, cards and invoices live in your NEXORA organisation.</span>
          </div>
        </Card>
        <Card title="How plans work">
          <ul className="list-plain">
            <li>Node limits apply when you enroll a node; existing nodes keep enforcing if you downgrade.</li>
            <li>Flow retention follows your plan (used by the rule simulator and investigations).</li>
            <li>A paid plan needs this installation linked to your NEXORA organisation with an API key that has the <span className="mono">neurawall:link</span> scope (Integrations).</li>
            <li>A failed renewal keeps your plan while the payment is retried.</li>
            <li>Yearly billing gives two months free.</li>
          </ul>
          {!admin && <div className="callout" style={{ marginTop: 12 }}>Only administrators can change the plan.</div>}
        </Card>
      </div>

      <div className="row" style={{ justifyContent: "space-between" }}>
        <h2>Plans</h2>
        <div className="segmented" role="group" aria-label="Billing interval">
          <button className={interval === "month" ? "on" : ""} onClick={() => setInterval("month")}>Monthly</button>
          <button className={interval === "year" ? "on" : ""} onClick={() => setInterval("year")}>Yearly — 2 months free</button>
        </div>
      </div>
      <div className="grid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(210px, 1fr))" }}>
        {b.plans.map((p) => {
          const current = p.id === plan.id;
          const yearly = interval === "year" && p.price_cents_year;
          let price = usd(p.price_cents_month);
          if (p.id === "enterprise_dedicated") price = "$5,000–15,000";
          else if (yearly) price = usd(p.price_cents_year);
          const per = p.id === "enterprise_dedicated" || interval === "month" || !p.price_cents_year ? "/ month" : "/ year";
          let action: ReactNode = null;
          if (current) action = <span className="faint">Your plan</span>;
          else if (admin && p.price_cents_month > 0 && p.self_serve) action = <a className="btn" href={b.manage_url} target="_blank" rel="noopener noreferrer">{b.linked ? "Change in NEXORA" : "Buy in NEXORA"}</a>;
          else if (p.price_cents_month > 0) action = <a className="btn" href={SALES + encodeURIComponent("NeuraWall " + p.name)}>Contact sales</a>;
          return (
            <div key={p.id} className="card kpi" style={{ gap: 10, borderColor: current ? "var(--accent)" : undefined }}>
              <div className="row"><b>{p.name}</b>{current && <Badge kind="active">current</Badge>}</div>
              <div><span className="value" style={{ fontSize: 22 }}>{price}</span> <span className="faint">{per}</span></div>
              <ul className="list-plain" style={{ fontSize: 12.5 }}>
                <li>{p.nodes_limit === null ? "Custom" : p.nodes_limit} enforcement node{p.nodes_limit === 1 ? "" : "s"}</li>
                <li>{p.retention_days === null ? "Custom" : `${p.retention_days}-day`} retention</li>
                <li>{llmAccess(p.llm_access)}</li>
                <li>{p.support} support</li>
              </ul>
              {action}
            </div>
          );
        })}
      </div>
      <p className="faint" style={{ margin: 0 }}>Professional services — architecture, deployment and training — at $125 per hour.</p>
    </>
  );
}
