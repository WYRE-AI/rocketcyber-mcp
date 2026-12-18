/**
 * rocketcyber_list_apps must not forward pagination params.
 *
 * RocketCyber's GET /v3/apps is not paginated and rejects unknown query
 * params (HTTP 400 '"pageSize" is not allowed'). The tool schema used to
 * advertise page/pageSize, so callers may still send them; they are dropped
 * before the request. Other list tools keep their pagination params.
 */

import { describe, it, expect, vi } from "vitest";
import { RocketCyberToolHandler } from "../handlers/tool.handler.js";
import { RocketCyberService } from "../services/rocketcyber.service.js";
import { TOOL_DEFINITIONS } from "../handlers/tool.definitions.js";
import { Logger } from "../utils/logger.js";

const logger = new Logger("error");

const appsResponse = {
  data: [{ id: 5, name: "Office 365" }],
  totalCount: 1,
  currentPage: 1,
  totalPages: 1,
};

function makeHandler() {
  const listApps = vi.fn().mockResolvedValue(appsResponse);
  const listAgents = vi.fn().mockResolvedValue(appsResponse);
  const service = { listApps, listAgents } as unknown as RocketCyberService;
  return { handler: new RocketCyberToolHandler(service, logger), listApps, listAgents };
}

describe("rocketcyber_list_apps pagination params", () => {
  it("drops page and pageSize before calling the service, keeping the filters", async () => {
    const { handler, listApps } = makeHandler();
    const result = await handler.callTool("rocketcyber_list_apps", {
      page: 2,
      pageSize: 50,
      accountId: 2,
      status: "active",
      sort: "name",
    });
    expect(result.isError).toBeUndefined();
    expect(listApps).toHaveBeenCalledTimes(1);
    expect(listApps).toHaveBeenCalledWith({ accountId: 2, status: "active", sort: "name" });
    const forwarded = listApps.mock.calls[0][0];
    expect(forwarded).not.toHaveProperty("pageSize");
    expect(forwarded).not.toHaveProperty("page");
  });

  it("forwards a call with no arguments unchanged", async () => {
    const { handler, listApps } = makeHandler();
    await handler.callTool("rocketcyber_list_apps", {});
    expect(listApps).toHaveBeenCalledWith({});
  });

  it("no longer advertises page or pageSize in its input schema", () => {
    const def = TOOL_DEFINITIONS.find((t) => t.name === "rocketcyber_list_apps")!;
    expect(def.inputSchema.properties).not.toHaveProperty("page");
    expect(def.inputSchema.properties).not.toHaveProperty("pageSize");
    expect(def.inputSchema.properties).toHaveProperty("accountId");
  });

  it("still forwards page and pageSize for other list tools", async () => {
    const { handler, listAgents } = makeHandler();
    await handler.callTool("rocketcyber_list_agents", { page: 2, pageSize: 50 });
    expect(listAgents).toHaveBeenCalledWith({ page: 2, pageSize: 50 });
    const def = TOOL_DEFINITIONS.find((t) => t.name === "rocketcyber_list_agents")!;
    expect(def.inputSchema.properties).toHaveProperty("pageSize");
  });
});
