import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, setAccessToken } from "../api/client";
import * as clientModule from "../api/client";
import {
  addDomainRule,
  addFilterList,
  fetchDnsQueries,
  fetchDnsStats,
  fetchDomainRules,
  fetchFilterLists,
  fetchTopClients,
  fetchTopDomains,
  removeDomainRule,
  removeFilterList,
  updateDomainRule,
  updateFilterList,
} from "../api/dnsApi";
import type {
  DNSQueryListResponse,
  DNSStatsResponse,
  DNSTopClientsResponse,
  DNSTopDomainsResponse,
  DomainRule,
  FilterList,
} from "../types/dns";

describe("dnsApi.fetchDnsQueries", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    setAccessToken(null);
  });

  afterEach(() => {
    setAccessToken(null);
  });

  it("calls /api/v1/dns/queries via apiRequest with trimmed filters and serialized scalars", async () => {
    const sampleResponse: DNSQueryListResponse = {
      queries: [],
      total_records: 0,
      filtered_records: 0,
      limit: 25,
      offset: 0,
      cursor: 120,
      earliest_timestamp: null,
    };

    const apiSpy = vi
      .spyOn(clientModule, "apiRequest")
      .mockResolvedValue(sampleResponse);

    const result = await fetchDnsQueries({
      limit: 25,
      offset: 0,
      cursor: 0,
      domain: "  ads.example.com  ",
      status: "  GRAVITY  ",
      client_ip: "  192.168.1.44  ",
      from_ts: " 2026-12-01T10:00:00Z ",
      until_ts: " 2026-12-01T11:00:00Z ",
      include_attribution: false,
    });

    expect(result).toEqual(sampleResponse);
    expect(apiSpy).toHaveBeenCalledTimes(1);

    const calledPath = apiSpy.mock.calls[0][0];
    const [basePath, rawQuery] = calledPath.split("?");
    expect(basePath).toBe("/api/v1/dns/queries");

    const parsed = new URLSearchParams(rawQuery);
    expect(parsed.get("limit")).toBe("25");
    expect(parsed.get("offset")).toBe("0");
    expect(parsed.get("cursor")).toBe("0");
    expect(parsed.get("domain")).toBe("ads.example.com");
    expect(parsed.get("status")).toBe("GRAVITY");
    expect(parsed.get("client_ip")).toBe("192.168.1.44");
    expect(parsed.get("from_ts")).toBe("2026-12-01T10:00:00Z");
    expect(parsed.get("until_ts")).toBe("2026-12-01T11:00:00Z");
    expect(parsed.get("include_attribution")).toBe("false");
  });

  it("omits blank and whitespace-only optional string parameters", async () => {
    const apiSpy = vi.spyOn(clientModule, "apiRequest").mockResolvedValue({
      queries: [],
      total_records: 0,
      filtered_records: 0,
      limit: 50,
      offset: 0,
      cursor: null,
      earliest_timestamp: null,
    });

    await fetchDnsQueries({
      domain: "   ",
      status: "",
      client_ip: "   ",
      from_ts: "",
      until_ts: "  ",
    });

    expect(apiSpy).toHaveBeenCalledWith("/api/v1/dns/queries");
  });

  it("preserves apiRequest auth header, credentials, and ApiError handling", async () => {
    setAccessToken("test-jwt-token");
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ detail: "Invalid IPv4/IPv6 address" }), {
        status: 422,
        headers: { "Content-Type": "application/json" },
      })
    );
    vi.stubGlobal("fetch", fetchMock);

    await expect(
      fetchDnsQueries({
        limit: 50,
        offset: 0,
        client_ip: "not-an-ip",
        include_attribution: false,
      })
    ).rejects.toMatchObject({
      name: "Error",
      status: 422,
      message: "Invalid IPv4/IPv6 address",
    } satisfies Partial<ApiError>);

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe(
      "/api/v1/dns/queries?limit=50&offset=0&client_ip=not-an-ip&include_attribution=false"
    );
    expect(init.credentials).toBe("include");
    expect(init.headers).toMatchObject({
      "Content-Type": "application/json",
      Authorization: "Bearer test-jwt-token",
    });
  });

  it("fetches DNS summary stats, top domains, and top clients with count serialization", async () => {
    const sampleStats: DNSStatsResponse = {
      total_queries: 500,
      blocked_queries: 100,
      allowed_queries: 400,
      forwarded_queries: 250,
      cached_queries: 150,
      percent_blocked: 20.0,
      unique_domains: 80,
      domains_being_blocked: 81000,
      active_clients: 6,
      blocking_enabled: true,
    };
    const sampleDomains: DNSTopDomainsResponse = {
      permitted: [{ domain: "example.com", count: 50 }],
      blocked: [{ domain: "ads.example.com", count: 25 }],
      limit: 25,
    };
    const sampleClients: DNSTopClientsResponse = {
      total_clients: [{ ip: "192.168.1.10", name: "nas.lan", count: 90 }],
      blocked_clients: [{ ip: "192.168.1.10", name: "nas.lan", count: 12 }],
      limit: 15,
    };

    setAccessToken("stats-jwt");
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify(sampleStats), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify(sampleDomains), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify(sampleClients), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      );
    vi.stubGlobal("fetch", fetchMock);

    const stats = await fetchDnsStats();
    const topDomains = await fetchTopDomains(25);
    const topClients = await fetchTopClients(15);

    expect(stats).toEqual(sampleStats);
    expect(topDomains).toEqual(sampleDomains);
    expect(topClients).toEqual(sampleClients);

    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      "/api/v1/dns/stats",
      expect.objectContaining({
        credentials: "include",
        headers: expect.objectContaining({
          Authorization: "Bearer stats-jwt",
        }),
      })
    );
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      "/api/v1/dns/top-domains?count=25",
      expect.objectContaining({ credentials: "include" })
    );
    expect(fetchMock).toHaveBeenNthCalledWith(
      3,
      "/api/v1/dns/top-clients?count=15",
      expect.objectContaining({ credentials: "include" })
    );
  });

  it("uses default count=10 for top-domains and top-clients and preserves ApiError on failure", async () => {
    const apiSpy = vi
      .spyOn(clientModule, "apiRequest")
      .mockResolvedValueOnce({ permitted: [], blocked: [], limit: 10 })
      .mockRejectedValueOnce(new ApiError(503, "Pi-hole offline"));

    await fetchTopDomains();
    expect(apiSpy).toHaveBeenNthCalledWith(1, "/api/v1/dns/top-domains?count=10");

    await expect(fetchTopClients()).rejects.toMatchObject({
      status: 503,
      message: "Pi-hole offline",
    });
    expect(apiSpy).toHaveBeenNthCalledWith(2, "/api/v1/dns/top-clients?count=10");
  });

  it("lists, adds, and deletes block/allow domain rules with path encoding and 204 handling", async () => {
    const sampleRule: DomainRule = {
      domain: "ads.example.com",
      rule_type: "deny",
      kind: "exact",
      comment: "Block tracker",
      enabled: true,
    };

    setAccessToken("rules-jwt");
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ rules: [sampleRule] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify(sampleRule), {
          status: 201,
          headers: { "Content-Type": "application/json" },
        })
      )
      .mockResolvedValueOnce(new Response(null, { status: 204 }))
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({ detail: "Allowed domain rule 'sub/bad' not found." }),
          {
            status: 404,
            headers: { "Content-Type": "application/json" },
          }
        )
      );
    vi.stubGlobal("fetch", fetchMock);

    const listRes = await fetchDomainRules("block");
    expect(listRes.rules).toEqual([sampleRule]);

    const addRes = await addDomainRule("allow", {
      domain: " trusted.example.com ",
      comment: "  ",
    });
    expect(addRes).toEqual(sampleRule);

    await expect(
      removeDomainRule("block", " ads.example.com ")
    ).resolves.toBeUndefined();

    await expect(removeDomainRule("allow", "sub/bad")).rejects.toMatchObject({
      status: 404,
      message: "Allowed domain rule 'sub/bad' not found.",
    });

    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      "/api/v1/dns/domains/block",
      expect.objectContaining({
        credentials: "include",
        headers: expect.objectContaining({
          Authorization: "Bearer rules-jwt",
        }),
      })
    );
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      "/api/v1/dns/domains/allow",
      expect.objectContaining({
        method: "POST",
        body: JSON.stringify({ domain: "trusted.example.com" }),
      })
    );
    expect(fetchMock).toHaveBeenNthCalledWith(
      3,
      "/api/v1/dns/domains/block/ads.example.com",
      expect.objectContaining({ method: "DELETE" })
    );
    expect(fetchMock).toHaveBeenNthCalledWith(
      4,
      "/api/v1/dns/domains/allow/sub%2Fbad",
      expect.objectContaining({ method: "DELETE" })
    );
  });

  it("updates exact domain rules via PATCH with partial payload and safe path encoding", async () => {
    const updatedRule: DomainRule = {
      domain: "ads.example.com",
      rule_type: "deny",
      kind: "exact",
      comment: "Updated note",
      enabled: false,
    };

    setAccessToken("patch-jwt");
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify(updatedRule), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ ...updatedRule, comment: null }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ detail: "Rule not found" }), {
          status: 404,
          headers: { "Content-Type": "application/json" },
        })
      );
    vi.stubGlobal("fetch", fetchMock);

    const toggled = await updateDomainRule("block", " ads.example.com ", {
      enabled: false,
    });
    expect(toggled).toEqual(updatedRule);

    await updateDomainRule("allow", "sub/domain.test", { comment: "   " });

    await expect(
      updateDomainRule("block", "missing.test", { comment: "New comment" })
    ).rejects.toMatchObject({
      status: 404,
      message: "Rule not found",
    });

    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      "/api/v1/dns/domains/block/ads.example.com",
      expect.objectContaining({
        method: "PATCH",
        credentials: "include",
        body: JSON.stringify({ enabled: false }),
        headers: expect.objectContaining({
          Authorization: "Bearer patch-jwt",
        }),
      })
    );
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      "/api/v1/dns/domains/allow/sub%2Fdomain.test",
      expect.objectContaining({
        method: "PATCH",
        body: JSON.stringify({ comment: null }),
      })
    );
  });

  it("manages filter list subscriptions via JSON bodies without URL path segments", async () => {
    const sampleList: FilterList = {
      id: 3,
      address: "https://example.org/hosts.txt",
      type: "block",
      comment: "Hosts list",
      groups: [0],
      enabled: true,
    };

    setAccessToken("lists-jwt");
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ lists: [sampleList] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify(sampleList), {
          status: 201,
          headers: { "Content-Type": "application/json" },
        })
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ ...sampleList, enabled: false }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      )
      .mockResolvedValueOnce(new Response(null, { status: 204 }))
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ detail: "Filter block list not found." }), {
          status: 404,
          headers: { "Content-Type": "application/json" },
        })
      );
    vi.stubGlobal("fetch", fetchMock);

    const listed = await fetchFilterLists("block");
    expect(listed.lists).toEqual([sampleList]);

    const created = await addFilterList({
      address: " https://example.org/hosts.txt ",
      type: "block",
      comment: " Hosts list ",
      enabled: true,
    });
    expect(created).toEqual(sampleList);

    const updated = await updateFilterList({
      address: "https://example.org/hosts.txt",
      type: "block",
      enabled: false,
    });
    expect(updated.enabled).toBe(false);

    await expect(
      removeFilterList({
        address: "https://example.org/hosts.txt",
        type: "block",
      })
    ).resolves.toBeUndefined();

    await expect(
      removeFilterList({
        address: "https://missing.example.org/hosts.txt",
        type: "block",
      })
    ).rejects.toMatchObject({
      status: 404,
      message: "Filter block list not found.",
    });

    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      "/api/v1/dns/lists?type=block",
      expect.objectContaining({
        credentials: "include",
        headers: expect.objectContaining({
          Authorization: "Bearer lists-jwt",
        }),
      })
    );
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      "/api/v1/dns/lists",
      expect.objectContaining({
        method: "POST",
        body: JSON.stringify({
          address: "https://example.org/hosts.txt",
          type: "block",
          comment: "Hosts list",
          enabled: true,
        }),
      })
    );
    expect(fetchMock).toHaveBeenNthCalledWith(
      3,
      "/api/v1/dns/lists",
      expect.objectContaining({
        method: "PATCH",
        body: JSON.stringify({
          address: "https://example.org/hosts.txt",
          type: "block",
          enabled: false,
        }),
      })
    );
    expect(fetchMock).toHaveBeenNthCalledWith(
      4,
      "/api/v1/dns/lists",
      expect.objectContaining({
        method: "DELETE",
        body: JSON.stringify({
          address: "https://example.org/hosts.txt",
          type: "block",
        }),
      })
    );
  });
});
