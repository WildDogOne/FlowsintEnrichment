r"""[Local] Username/UPN -> its e-mail domain (no external calls).

Many Username nodes in an Entra/XDR sketch are actually UPNs
(`jsmith@contoso.com`, `jsmith@sub.contoso.com`). This enricher splits at the
last `@` and adds one `Domain` node per UPN plus a `HAS_DOMAIN` edge — the
same shape as upstream `email_to_domain`, so the domain-side enrichers
(dns, whois, asn, ...) become one click away from an account node.

Caveats:
- The full right-hand side is kept, subdomains included: `sub.contoso.com`
  stays `sub.contoso.com` (the Domain type itself marks root vs. sub via
  `root`, and `domain_to_root_domain` does the reduction).
- Bare usernames (`jsmith`, `CORP\jsmith`) have no domain — reported as a
  graph message, not silently dropped, and never a failed scan.
- `@` inside the local part is handled by splitting at the LAST `@`.
"""

from typing import Dict, List, Optional

from flowsint_core.core.enricher_base import Enricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.domain import Domain
from flowsint_types.username import Username


@flowsint_enricher
class UsernameToDomainEnricher(Enricher):
    """Extract the e-mail domain from UPN-style usernames."""

    InputType = Username
    OutputType = Domain

    @classmethod
    def name(cls) -> str:
        return "username_to_domain"

    @classmethod
    def category(cls) -> str:
        return "Username"

    @classmethod
    def key(cls) -> str:
        return "value"  # input type's primary property (all Username siblings)

    @classmethod
    def icon(cls) -> Optional[str]:
        return "domain"  # TYPE_TO_ICON key (enricher sidebar) - output type

    @classmethod
    def required_params(cls) -> bool:
        return False

    async def scan(self, data: List[InputType]) -> List[OutputType]:
        # Map per input so postprocess() survives duplicates and ordering;
        # absent key = no domain in the value (bare username), None = invalid.
        self._domains: Dict[str, Optional[Domain]] = {}
        results: List[OutputType] = []

        for username in data:
            domain = self._extract_domain(username.value)
            if domain is None:
                self._domains[username.value] = None
                continue
            self._domains[username.value] = domain
            results.append(domain)

        return results

    def postprocess(
        self, results: List[OutputType], input_data: Optional[List[InputType]] = None
    ) -> List[OutputType]:
        domains: Dict[str, Optional[Domain]] = getattr(self, "_domains", {})

        for username in input_data or []:
            self.create_node(username)
            domain = domains.get(username.value)
            if domain is None:
                self.log_graph_message(
                    f"No e-mail domain in '{username.value}' — "
                    "bare username or invalid domain part."
                )
                continue
            self.create_node(domain)
            self.create_relationship(username, domain, "HAS_DOMAIN")
            self.log_graph_message(
                f"Extracted domain for {username.value} -> domain: {domain.domain}"
            )

        return results

    @staticmethod
    def _extract_domain(value: str) -> Optional[Domain]:
        """`jsmith@sub.contoso.com` -> Domain(sub.contoso.com); no `@` -> None."""
        raw = value.strip()
        if "@" not in raw:
            return None
        # Split at the LAST @: local parts may contain '@' (quoted/legacy UPNs).
        right = raw.rsplit("@", 1)[1].strip()
        try:
            return Domain(domain=right)
        except Exception:
            # `jsmith@localhost` etc. — Domain validation rejects it.
            return None


InputType = UsernameToDomainEnricher.InputType
OutputType = UsernameToDomainEnricher.OutputType
