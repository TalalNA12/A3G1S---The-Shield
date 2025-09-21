import dns.asyncresolver

async def resolve_a(domain: str, timeout: float = 1.0) -> list[str]:
    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = timeout
    try:
        ans = await resolver.resolve(domain, "A")
        return [r.address for r in ans]
    except Exception:
        return []
