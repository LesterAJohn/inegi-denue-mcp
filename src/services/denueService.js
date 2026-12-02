const DEFAULT_TIMEOUT_MS = 15_000;
const OPERATIONS = [
  ["GET", "/Buscar/{condicion}/{latitud},{longitud}/{distancia}/{token}", "Search establishments around coordinates."],
  ["GET", "/Ficha/{id}/{token}", "Fetch one establishment record."],
  ["GET", "/Nombre/{nombre}/{entidad}/{registroInicial}/{registroFinal}/{token}", "Search establishments by name."],
  ["GET", "/BuscarEntidad/{condicion}/{entidad}/{registroInicial}/{registroFinal}/{token}", "Search establishments by condition and state."],
  ["GET", "/BuscarAreaAct/{entidad}/{municipio}/{localidad}/{ageb}/{manzana}/{sector}/{subsector}/{rama}/{clase}/{nombre}/{registroInicial}/{registroFinal}/{id}/{token}", "Search by geography, activity, name, and establishment id."],
  ["GET", "/BuscarAreaActEstr/{entidad}/{municipio}/{localidad}/{ageb}/{manzana}/{sector}/{subsector}/{rama}/{clase}/{nombre}/{registroInicial}/{registroFinal}/{id}/{estrato}/{token}", "Search by geography, activity, name, establishment id, and employee stratum."],
  ["GET", "/Cuantificar/{actividades}/{areas}/{estrato}/{token}", "Count establishments by activity, area, and employee stratum."]
];

function pathValue(value) {
  return encodeURIComponent(String(value));
}

function parseBody(contentType, text) {
  if (!text) return null;
  if (contentType.includes("application/json")) {
    try {
      return JSON.parse(text);
    } catch {
      throw Object.assign(new Error("DENUE returned invalid JSON"), { status: 502 });
    }
  }
  return text;
}

async function readBoundedBody(response, maxBytes) {
  const declaredLength = Number(response.headers.get("content-length") ?? 0);
  if (declaredLength > maxBytes) {
    throw Object.assign(new Error("DENUE response exceeds configured maximum size"), { status: 502 });
  }
  if (!response.body?.getReader) {
    const text = await response.text();
    if (Buffer.byteLength(text, "utf8") > maxBytes) {
      throw Object.assign(new Error("DENUE response exceeds configured maximum size"), { status: 502 });
    }
    return text;
  }

  const reader = response.body.getReader();
  const chunks = [];
  let bytes = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      if (bytes > maxBytes) {
        await reader.cancel();
        throw Object.assign(new Error("DENUE response exceeds configured maximum size"), { status: 502 });
      }
      chunks.push(Buffer.from(value));
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks).toString("utf8");
}

function formatCoordinates(latitude, longitude) {
  return `${latitude},${longitude}`;
}

export class DenueServiceClient {
  constructor({ baseUrl, timeoutMs = DEFAULT_TIMEOUT_MS, maxResponseBytes = 5 * 1024 * 1024, fetchImpl = fetch }) {
    const parsed = new URL(String(baseUrl));
    if (parsed.protocol !== "https:" && !["localhost", "127.0.0.1", "::1"].includes(parsed.hostname)) {
      throw new Error("DENUE_API_BASE_URL must use HTTPS except for localhost test servers");
    }
    this.baseUrl = parsed.toString().replace(/\/+$/, "");
    this.basePath = parsed.pathname.replace(/\/+$/, "");
    this.timeoutMs = Number(timeoutMs) > 0 ? Number(timeoutMs) : DEFAULT_TIMEOUT_MS;
    this.maxResponseBytes = Number(maxResponseBytes) > 0 ? Number(maxResponseBytes) : 5 * 1024 * 1024;
    this.fetchImpl = fetchImpl;
  }

  getConnectionInfo() {
    return {
      baseUrl: this.baseUrl,
      timeoutMs: this.timeoutMs,
      authentication: "per-authenticated-principal Vault credential",
      nativeTlsForMcp: "disabled by default; independent from upstream HTTPS"
    };
  }

  listKnownEndpoints() {
    return OPERATIONS.map(([method, path, description]) => ({
      apiVersion: "v1",
      method,
      path: `${this.basePath}${path}`,
      classification: "read-only",
      description
    }));
  }

  async healthCheck() {
    return {
      ok: true,
      status: "configured",
      upstream: new URL(this.baseUrl).origin,
      networkCheck: false,
      note: "DENUE does not document a health endpoint; no upstream request was made."
    };
  }

  async request(path, token) {
    const credential = String(token ?? "").trim();
    if (!credential) {
      throw Object.assign(new Error("A DENUE API token is required"), { status: 401 });
    }

    const url = new URL(`${this.baseUrl}/${String(path).replace(/^\/+/, "")}`);
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const response = await this.fetchImpl(url, {
        method: "GET",
        headers: { Accept: "application/json" },
        signal: controller.signal
      });
      const text = await readBoundedBody(response, this.maxResponseBytes);
      const data = parseBody(String(response.headers.get("content-type") ?? ""), text);
      if (!response.ok) {
        throw Object.assign(new Error(`DENUE request failed with HTTP ${response.status}`), {
          status: response.status >= 400 && response.status < 500 ? response.status : 502
        });
      }
      return {
        apiVersion: "v1",
        method: "GET",
        status: response.status,
        contentType: response.headers.get("content-type") ?? "",
        data
      };
    } catch (error) {
      if (error?.name === "AbortError") {
        throw Object.assign(new Error("DENUE request timed out"), { status: 504 });
      }
      throw error;
    } finally {
      clearTimeout(timeoutId);
    }
  }

  searchNearby(args, token) {
    const path = `Buscar/${pathValue(args.condition)}/${formatCoordinates(args.latitude, args.longitude)}/${args.distanceMeters}/${pathValue(token)}`;
    return this.request(path, token);
  }

  getEstablishment(args, token) {
    return this.request(`Ficha/${pathValue(args.establishmentId)}/${pathValue(token)}`, token);
  }

  searchByName(args, token) {
    const path = `Nombre/${pathValue(args.name)}/${args.entityCode}/${args.initialRecord}/${args.finalRecord}/${pathValue(token)}`;
    return this.request(path, token);
  }

  searchByEntity(args, token) {
    const path = `BuscarEntidad/${pathValue(args.condition)}/${args.entityCode}/${args.initialRecord}/${args.finalRecord}/${pathValue(token)}`;
    return this.request(path, token);
  }

  searchByAreaActivity(args, token) {
    const values = [
      args.entityCode, args.municipalityCode, args.localityCode, args.agebCode,
      args.blockCode, args.sectorCode, args.subsectorCode, args.branchCode,
      args.classCode, pathValue(args.name), args.initialRecord, args.finalRecord,
      args.establishmentId
    ];
    return this.request(`BuscarAreaAct/${values.join("/")}/${pathValue(token)}`, token);
  }

  searchByAreaActivityAndStratum(args, token) {
    const values = [
      args.entityCode, args.municipalityCode, args.localityCode, args.agebCode,
      args.blockCode, args.sectorCode, args.subsectorCode, args.branchCode,
      args.classCode, pathValue(args.name), args.initialRecord, args.finalRecord,
      args.establishmentId, args.stratum
    ];
    return this.request(`BuscarAreaActEstr/${values.join("/")}/${pathValue(token)}`, token);
  }

  quantify(args, token) {
    const activities = args.activityCodes.map(pathValue).join(",");
    const areas = args.geographicCodes.map(pathValue).join(",");
    return this.request(`Cuantificar/${activities}/${areas}/${args.stratum}/${pathValue(token)}`, token);
  }
}
