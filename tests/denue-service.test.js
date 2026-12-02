import assert from "node:assert/strict";
import test from "node:test";

import { DenueServiceClient } from "../src/services/denueService.js";

function response(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json" }
  });
}

test("DENUE adapter uses documented v1 paths and never includes credentials in tool output", async () => {
  const requests = [];
  const client = new DenueServiceClient({
    baseUrl: "https://www.inegi.org.mx/app/api/denue/v1/consulta",
    fetchImpl: async (url, options) => {
      requests.push({ url: new URL(url), options });
      return response([{ Id: "34185" }]);
    }
  });

  const result = await client.searchNearby({
    condition: "cafetería",
    latitude: 21.8,
    longitude: -102.2,
    distanceMeters: 250
  }, "secret-token");

  assert.equal(requests[0].url.pathname, "/app/api/denue/v1/consulta/Buscar/cafeter%C3%ADa/21.8,-102.2/250/secret-token");
  assert.equal(requests[0].options.method, "GET");
  assert.deepEqual(result.data, [{ Id: "34185" }]);
  assert.equal(JSON.stringify(result).includes("secret-token"), false);
  assert.equal(client.listKnownEndpoints().length, 7);
});

test("DENUE adapter builds documented entity, area, stratum, and quantify routes", async () => {
  const paths = [];
  const client = new DenueServiceClient({
    baseUrl: "https://www.inegi.org.mx/app/api/denue/v1/consulta",
    fetchImpl: async (url) => {
      paths.push(new URL(url).pathname);
      return response([]);
    }
  });
  const token = "token";
  await client.searchByEntity({
    condition: "restaurantes", entityCode: "14", initialRecord: 1, finalRecord: 10
  }, token);
  await client.searchByAreaActivity({
    entityCode: "01", municipalityCode: "0", localityCode: "0", agebCode: "0",
    blockCode: "0", sectorCode: "46", subsectorCode: "462", branchCode: "4621",
    classCode: "0", name: "oxxo", initialRecord: 1, finalRecord: 15,
    establishmentId: "0"
  }, token);
  await client.searchByAreaActivityAndStratum({
    entityCode: "01", municipalityCode: "0", localityCode: "0", agebCode: "0",
    blockCode: "0", sectorCode: "0", subsectorCode: "0", branchCode: "0",
    classCode: "0", name: "0", initialRecord: 1, finalRecord: 15,
    establishmentId: "0", stratum: "1"
  }, token);
  await client.quantify({ activityCodes: ["111", "112"], geographicCodes: ["01001", "01005"], stratum: "0" }, token);

  assert.match(paths[0], /\/BuscarEntidad\/restaurantes\/14\/1\/10\/token$/);
  assert.match(paths[1], /\/BuscarAreaAct\/01\/0\/0\/0\/0\/46\/462\/4621\/0\/oxxo\/1\/15\/0\/token$/);
  assert.match(paths[2], /\/BuscarAreaActEstr\/01\/0\/0\/0\/0\/0\/0\/0\/0\/0\/1\/15\/0\/1\/token$/);
  assert.match(paths[3], /\/Cuantificar\/111,112\/01001,01005\/0\/token$/);
});

test("DENUE adapter enforces HTTPS except local tests and redacts failed requests", async () => {
  assert.throws(() => new DenueServiceClient({ baseUrl: "http://example.com/api" }), /must use HTTPS/);

  const client = new DenueServiceClient({
    baseUrl: "http://127.0.0.1:8080/consulta",
    fetchImpl: async () => response({ message: "no" }, 403)
  });
  await assert.rejects(client.getEstablishment({ establishmentId: "34185" }, "secret-token"), (error) => {
    assert.equal(error.status, 403);
    assert.equal(error.message.includes("secret-token"), false);
    return true;
  });

  const bounded = new DenueServiceClient({
    baseUrl: "https://www.inegi.org.mx/consulta",
    maxResponseBytes: 4,
    fetchImpl: async () => new Response("response-too-large", { headers: { "content-type": "text/plain" } })
  });
  await assert.rejects(bounded.getEstablishment({ establishmentId: "1" }, "secret-token"), {
    status: 502,
    message: "DENUE response exceeds configured maximum size"
  });
});
