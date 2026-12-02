# DENUE API coverage

Source: [API del DENUE](https://www.inegi.org.mx/servicios/api_denue.html)
Snapshot: [`docs/denue-api-documentation.html`](../docs/denue-api-documentation.html) (retrieved 2026-11-07)

This reviewed inventory is normalized from the supplied official HTML snapshot. The documentation provides URL examples and parameter descriptions, not an OpenAPI document.

Required callable operations covered: 7/7.

| Operation | Method | Normalized path | MCP tool | Classification | Status |
| --- | --- | --- | --- | --- | --- |
| buscar | GET | `/app/api/denue/v1/consulta/Buscar/{condition}/{latitude},{longitude}/{distanceMeters}/{token}` | `denue_search_nearby` | read-only | implemented |
| ficha | GET | `/app/api/denue/v1/consulta/Ficha/{establishmentId}/{token}` | `denue_get_establishment` | read-only | implemented |
| nombre | GET | `/app/api/denue/v1/consulta/Nombre/{name}/{entityCode}/{initialRecord}/{finalRecord}/{token}` | `denue_search_by_name` | read-only | implemented |
| buscarEntidad | GET | `/app/api/denue/v1/consulta/BuscarEntidad/{condition}/{entityCode}/{initialRecord}/{finalRecord}/{token}` | `denue_search_by_entity` | read-only | implemented |
| buscarAreaAct | GET | `/app/api/denue/v1/consulta/BuscarAreaAct/{entityCode}/{municipalityCode}/{localityCode}/{agebCode}/{blockCode}/{sectorCode}/{subsectorCode}/{branchCode}/{classCode}/{name}/{initialRecord}/{finalRecord}/{establishmentId}/{token}` | `denue_search_by_area_activity` | read-only | implemented |
| buscarAreaActEstr | GET | `/app/api/denue/v1/consulta/BuscarAreaActEstr/{entityCode}/{municipalityCode}/{localityCode}/{agebCode}/{blockCode}/{sectorCode}/{subsectorCode}/{branchCode}/{classCode}/{name}/{initialRecord}/{finalRecord}/{establishmentId}/{stratum}/{token}` | `denue_search_by_area_activity_stratum` | read-only | implemented |
| cuantificar | GET | `/app/api/denue/v1/consulta/Cuantificar/{activityCodes}/{geographicCodes}/{stratum}/{token}` | `denue_quantify` | read-only | implemented |

All documented callable operations are read-only GET queries. The source documents no write/mutation API. DENUE API tokens are appended to upstream path segments as required by the source, stored only in Vault, and never included in MCP responses or diagnostics.

The source snapshot does not publish an OpenAPI schema or complete error catalog. Response descriptions above therefore distinguish documented examples from unspecified schema details; no undocumented endpoint or response field is inferred.
