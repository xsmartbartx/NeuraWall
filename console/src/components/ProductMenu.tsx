import { useApi } from "../lib/hooks";
import { NEXORA_LINKS, NEXORA_PRODUCTS } from "../lib/nexora";
import type { SsoConfig } from "../lib/sso";

/**
 * Moving between NEXORA products from the top bar. Only where people sign in with NEXORA: a
 * self-hosted installation without it has no other NEXORA products to go to. A native popover, so
 * the browser closes it on Escape or a click outside and returns focus to the button.
 */
export function ProductMenu() {
  const { data: sso } = useApi<SsoConfig>("/auth/sso/config");
  if (!sso?.enabled) return null;
  return (
    <>
      <button className="small ghost" popoverTarget="nexora-products" aria-label="NEXORA products" title="NEXORA products">
        <svg width="16" height="16" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">
          <path d="M1 1h6v6H1zM9 1h6v6H9zM1 9h6v6H1zM9 9h6v6H9z" />
        </svg>
      </button>
      <nav id="nexora-products" className="product-menu" popover="auto" aria-label="NEXORA products">
        <ul>
          {NEXORA_PRODUCTS.map((p) => (
            <li key={p.name}>
              <a href={p.href} aria-current={p.name === "NeuraWall" ? "true" : undefined}>
                <b>{p.name}</b><small>{p.about}</small>
              </a>
            </li>
          ))}
        </ul>
        <ul>
          {NEXORA_LINKS.map((l) => <li key={l.name}><a href={l.href}>{l.name}</a></li>)}
        </ul>
      </nav>
    </>
  );
}
