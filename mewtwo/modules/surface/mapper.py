"""Attack surface mapper — combines heuristics + AI expansion."""

from __future__ import annotations

from pathlib import Path

from ... import guard
from ...db import get_db
from ...models.surface import AttackVector, VectorCategory
from ...storage.recon import ReconRepository
from ...storage.surface import SurfaceRepository
from ...utils.console import info, success, warn
from .heuristics import map_from_recon


async def _authenticated_discovery(target_id: str, recon: ReconRepository, auth) -> int:
    """Crawl alive, in-scope hosts while logged in so endpoints behind the login land in the URL set.

    Every request goes through the scope guard; credentials are host-bound. Returns URLs stored."""
    from ..recon.crawler import crawl

    scope = guard.policy().scope
    alive = [s["hostname"] for s in recon.subdomains_for(target_id) if s.get("is_alive")]
    seeds = [h for h in alive if scope.allows(f"https://{h}/") or scope.allows(f"http://{h}/")]
    if not seeds:
        warn("  no alive in-scope hosts to crawl authenticated; map uses existing recon only")
        return 0
    stored = 0
    for host in seeds[:10]:
        for scheme in ("https", "http"):
            urls = await crawl(target_id, f"{scheme}://{host}/", depth=2, auth=auth)
            if any(u.status_code for u in urls):
                for u in urls:
                    recon.upsert_url(u)
                    stored += 1
                break
    success(f"Authenticated crawl added {stored} URL(s) to the surface")
    return stored


async def run_surface_map(
    target_id: str,
    db_path: Path,
    use_ai: bool = True,
    auth=None,
) -> list[AttackVector]:
    """Map attack surface from recon data. Optionally expand with AI.

    With ``auth`` (a ``ScopedAuth``), an authenticated crawl of the alive in-scope hosts runs first,
    so endpoints that only appear once logged in are discovered and mapped alongside the rest."""
    db = get_db(db_path)
    recon = ReconRepository(db)
    surf = SurfaceRepository(db)

    if auth is not None:
        info("Discovering authenticated surface (logged-in crawl)...")
        await _authenticated_discovery(target_id, recon, auth)

    urls = recon.urls_for(target_id)
    techs = recon.techs_for(target_id)
    secrets = recon.js_secrets_for(target_id)
    subs = recon.subdomains_for(target_id)

    info("Running heuristic surface mapping...")
    vectors = map_from_recon(target_id, urls, techs, secrets, subs)
    success(f"Heuristics identified {len(vectors)} attack vector(s)")

    if use_ai and not (urls or subs or techs or secrets or vectors):
        info("No recon data yet, so the AI surface expansion was skipped.")
    elif use_ai:
        try:
            from ...modules.ai.client import AIClient
            client = AIClient()
            info("Expanding attack surface with AI...")
            recon_summary = {
                "subdomain_count": len(subs),
                "alive_subdomains": [s["hostname"] for s in subs if s.get("is_alive")][:20],
                "url_count": len(urls),
                "sample_urls": [u["url"] for u in urls[:20]],
                "technologies": [t["name"] for t in techs],
                "js_secret_types": list({s["secret_type"] for s in secrets}),
            }
            existing = [{"category": v.category, "title": v.title, "url": v.url} for v in vectors]
            result = client.expand_attack_surface(recon_summary, existing, db_path)
            ai_vectors_data = result.get("vectors", [])
            ai_vectors = []
            for vd in ai_vectors_data:
                try:
                    av = AttackVector(
                        target_id=target_id,
                        category=VectorCategory(vd["category"]),
                        title=vd["title"],
                        description=vd["description"],
                        url=vd["url"],
                        parameters=vd.get("parameters", []),
                        risk_rating=vd.get("risk_rating", "medium"),
                        rationale=vd.get("rationale", ""),
                    )
                    ai_vectors.append(av)
                except Exception:
                    continue
            vectors.extend(ai_vectors)
            success(f"AI added {len(ai_vectors)} additional vector(s)")
        except Exception as e:
            info(f"AI expansion skipped: {e}")

    for v in vectors:
        surf.upsert(v)

    return vectors
