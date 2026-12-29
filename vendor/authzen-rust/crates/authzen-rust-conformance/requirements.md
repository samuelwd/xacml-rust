# The requirements of the text, and what tests them

The text is OpenID's Authorization API 1.0, the Final of 11 January 2026
(<https://openid.net/specs/authorization-api-1_0.html>), read from its first
section to its last. It is the same, word for word, as `api/authorization-api-1_0.md`
in github.com/openid/authzen at commit a73f46c, but for references and layout.

The first table has every MUST, MUST NOT, REQUIRED, SHOULD, SHOULD NOT and
RECOMMENDED of the text, in its order. The text has no SHALL and no NOT
RECOMMENDED. The second table has the plain statements that cases rest on.

- **Binds** says who has to keep it: the PDP is the server, the PEP is the
  client.
- **Tested by** names the cases. A name that begins with `c-` is the working
  group's own, from its certification scenario
  (`certification/authorization-api-1_0-scenario.md` in the same repository),
  and one that begins with `AR-` is ours. `AR-C...` cases test a client, the
  others a server. A rule that binds the client on what a request holds is
  tested on a server as well: it has to refuse a request that breaks it.
- "Noted: " before a name means that the case takes every reading that the text
  leaves open, and reports which one it saw. It fails only for an answer that no
  reading allows, such as one that isn't valid JSON.
- `tests/it/requirements.rs` holds this file and the cases to each other.

## Requirements

| No. | Section | Binds | Word | The text | Tested by |
| --- | --- | --- | --- | --- | --- |
| R1 | 2 | both | RECOMMENDED | Support for OAuth 2.0 ... is RECOMMENDED | None: the text leaves how a caller authenticates out of its scope, and nothing on the wire says that it is OAuth. The suite sends whatever `Authorization` it is given. |
| R2 | 4 | later documents | MUST NOT | MUST NOT modify the API described here | None: binds those who write later versions. |
| R3 | 4 | PDP | SHOULD | Endpoints for version 1.0 SHOULD include `v1` | `AR-M04` |
| R4 | 5.1 | PEP | REQUIRED | two REQUIRED keys, `type` and `id`, which have a string value | `c-2-4-2.subject-type`, `c-2-4-2.subject-id`, `c-2-4-6.subject`, `AR-F05`, `AR-F06` |
| R5 | 5.1 | PEP | REQUIRED | `type`: REQUIRED. A string value (subject) | `c-2-4-2.subject-type`, `AR-F05`, `AR-F13`, `AR-E02`, `AR-B20`, `AR-S07`, `AR-CS11` |
| R6 | 5.1 | PEP | REQUIRED | `id`: REQUIRED. A string value containing the unique identifier (subject) | `c-2-4-2.subject-id`, `c-4-7-2.resource`, `c-4-7-2.action`, `AR-F06`, `AR-F13`, `AR-E03`, `AR-B20`, `AR-S07`, `AR-CS11` |
| R7 | 5.2 | PEP | REQUIRED | `type`: REQUIRED. A string value (resource) | `c-2-4-2.resource-type`, `AR-F08`, `AR-F13`, `AR-E02`, `AR-B20`, `AR-S07`, `AR-CS11` |
| R8 | 5.2 | PEP | REQUIRED | `id`: REQUIRED. A string value containing the unique identifier (resource) | `c-2-4-2.resource-id`, `c-3-4-1`, `c-4-7-2.subject`, `AR-F09`, `AR-F13`, `AR-E03`, `AR-B20`, `AR-S07`, `AR-CS11` |
| R9 | 5.3 | PEP | REQUIRED | contains a REQUIRED `name` key with a string value | `c-2-4-2.action-name`, `c-2-4-6.action-name`, `AR-F07` |
| R10 | 5.3 | PEP | REQUIRED | `name`: REQUIRED. A string value containing the name of the Action | `c-2-4-2.action-name`, `AR-F07`, `AR-F13`, `AR-E03`, `AR-B20`, `AR-S07`, `AR-CS11` |
| R11 | 5.5 | PDP | REQUIRED | contains a REQUIRED `decision` key with a `boolean` value | `c-2-3-1`, `AR-CE10`, `AR-CE11`, `AR-CB07` |
| R12 | 5.5 | PDP | REQUIRED | `decision`: REQUIRED. A boolean value | `c-2-2-1`, `c-2-2-2`, `c-2-3-1`, `c-3-3-3`, `AR-CE01`, `AR-CE02`, `AR-CE10`, `AR-CE11`, `AR-CB07`, `AR-CB08` |
| R13 | 5.5 | PEP | MUST NOT | is denied and MUST NOT be permitted to go forward | `AR-E06`, `AR-B15`, `AR-B16`, `AR-CE02`, `AR-CE28`, `AR-CB05`, `AR-CB07`, `AR-CT04` |
| R14 | 6.1 | PEP | REQUIRED | `subject`: REQUIRED (evaluation) | `c-2-4-1.subject`, `c-5-3`, `AR-F01`, `AR-S06`, `AR-CR01` |
| R15 | 6.1 | PEP | REQUIRED | `action`: REQUIRED (evaluation) | `c-2-4-1.action`, `AR-F02`, `AR-CR01` |
| R16 | 6.1 | PEP | REQUIRED | `resource`: REQUIRED (evaluation) | `c-2-4-1.resource`, `AR-F03`, `AR-CR01` |
| R17 | 7.1.1 | PEP | MUST | any of these keys omitted from an evaluation object MUST be provided as a top-level key | `c-3-2-7`, `c-3-4-4`, `AR-B01`, `AR-B05`, `AR-B19`, `AR-CB01` |
| R18 | 7.2 | PDP | RECOMMENDED | it is RECOMMENDED that the `decision` key of the response be omitted | `c-3-3-4`, `AR-CB09` |
| R19 | 8.1 | PDP | SHOULD | when subsequently used in an Access Evaluation API call, SHOULD result in a `"decision": true` | `AR-S05`, `AR-S12` |
| R20 | 8.1 | PDP | RECOMMENDED | it is RECOMMENDED that a search be performed transitively | None: whether there is anything to traverse is a matter of the policy behind the server, and the reference table has no groups. |
| R21 | 8.2 | PDP | MUST | MUST be clearly identified by the inclusion of a `page` object containing a non-empty, opaque `next_token` | `c-4-5-4`, `AR-P01`, `AR-CS13` |
| R22 | 8.2 | PEP | MUST | all entities ... and pagination parameters ... MUST be identical to the preceding request | `AR-P02`, `AR-P06`, `AR-CS02` |
| R23 | 8.2 | PDP | SHOULD | PDPs SHOULD return an error when any entity or parameter has been changed | `AR-P02`, `AR-P04` |
| R24 | 8.2 | PEP | SHOULD | SHOULD use the core pagination mechanism described above | `AR-CS02`, `AR-CS06` |
| R25 | 8.2.1 | PEP | MUST | all values from the initial request MUST remain identical for subsequent pages | `AR-P02`, `AR-P06`, `AR-CS02` |
| R26 | 8.2.1 | PDP | SHOULD | If a different value is provided mid-pagination the PDP SHOULD return an error | `AR-P02`, `AR-P04` |
| R27 | 8.2.1 | extensions | MUST | they MUST be defined in a specification referenced in the ... Capabilities Registry | None: binds whoever writes an extension, and nothing on the wire shows its specification. |
| R28 | 8.2.1 | PDP | MUST | MUST declare support for the corresponding capability URN in its `supported_capabilities` metadata | None: the suite sends no key of an extension that a server could support, and can't tell from a response that it supports one. |
| R29 | 8.2.2 | PDP | MUST | if a response does not contain the entire result set, it MUST include this object | `c-4-5-4`, `AR-P01`, `AR-P14`, `AR-CS13` |
| R30 | 8.2.2 | PDP | REQUIRED | `next_token`: REQUIRED. An opaque string value | `c-4-5-1`, `c-4-5-2`, `c-4-5-3`, `AR-P01`, `AR-CS02`, `AR-CS12`. Noted: `AR-CS05` |
| R31 | 8.2.2 | PDP | MUST | If there are no more results after this page, its value MUST be an empty string | `AR-P01`, `AR-CS02`, `AR-CS14`, `AR-CS15` |
| R32 | 8.3 | PDP | RECOMMENDED | It is RECOMMENDED that the `page` object be the first key in the response | `AR-P13` |
| R33 | 8.3 | PDP | REQUIRED | `results`: REQUIRED. An array containing zero or more entities | `c-4-2-1`, `c-4-2-2`, `c-4-2-4`, `c-4-3-1`, `c-4-3-2`, `c-4-3-4`, `c-4-4-1`, `c-4-4-2`, `c-4-4-3`, `c-4-6-1.action`, `c-4-6-1.resource`, `c-4-6-1.subject`, `c-4-6-2.subject`, `c-4-6-2.resource`, `c-4-6-2.action`, `AR-S01`, `AR-S02`, `AR-S03`, `AR-S04`, `AR-CS01`, `AR-CS03`, `AR-CS10` |
| R34 | 8.3 | PDP | MUST | It MUST contain only entities of the type being searched for | `c-4-2-1`, `c-4-3-1`, `c-4-4-1`, `AR-S01`, `AR-S02`, `AR-S03`, `AR-CS11` |
| R35 | 8.4.1 | PEP | REQUIRED, MUST | `subject`: REQUIRED ... The Subject MUST contain a `type` | `c-5-3`, `AR-S06`, `AR-S07`, `AR-CS01` |
| R36 | 8.4.1 | PEP | SHOULD | the Subject `id` SHOULD be omitted | None: what a client sends is what its caller asks for. The suite's own searches leave it out. |
| R37 | 8.4.1 | PDP | MUST | if present, MUST be ignored (the subject's `id`) | `c-4-2-3`. Noted: `AR-S09` |
| R38 | 8.4.1 | PEP | REQUIRED | `action`: REQUIRED (subject search) | `c-4-7-1.subject`, `AR-S06`, `AR-CS01` |
| R39 | 8.4.1 | PEP | REQUIRED | `resource`: REQUIRED (subject search) | `c-4-7-2.subject`, `AR-S06`, `AR-CS01` |
| R40 | 8.5.1 | PEP | REQUIRED | `subject`: REQUIRED (resource search) | `c-4-7-1.resource`, `c-4-7-2.resource`, `c-5-3`, `AR-S06`, `AR-CS01` |
| R41 | 8.5.1 | PEP | REQUIRED | `action`: REQUIRED (resource search) | `AR-S06`, `AR-CS01` |
| R42 | 8.5.1 | PEP | REQUIRED, MUST | `resource`: REQUIRED ... The Resource MUST contain a `type` | `AR-S06`, `AR-S07`, `AR-CS01` |
| R43 | 8.5.1 | PEP | SHOULD | the Resource `id` SHOULD be omitted | None: as R36. |
| R44 | 8.5.1 | PDP | MUST | if present, MUST be ignored (the resource's `id`) | `c-4-3-3`. Noted: `AR-S09` |
| R45 | 8.6.1 | PEP | REQUIRED | `subject`: REQUIRED (action search) | `c-4-7-2.action`, `c-5-3`, `AR-S06`, `AR-CS01` |
| R46 | 8.6.1 | PEP | REQUIRED | `resource`: REQUIRED (action search) | `c-4-7-1.action`, `AR-S06`, `AR-CS01` |
| R47 | 9 | PDP | RECOMMENDED | It is RECOMMENDED that PDPs provide metadata | `c-6-2`, `c-6-6` |
| R48 | 9.1.1 | PDP | REQUIRED | `policy_decision_point`: REQUIRED ... uses the "https" scheme and has no query or fragment | `c-6-3`, `AR-CD11`, `AR-CD19` |
| R49 | 9.1.1 | PDP | REQUIRED | `access_evaluation_endpoint`: REQUIRED | `c-6-3`, `AR-M03`, `AR-CD11`, `AR-CD13` |
| R50 | 9.1.3 | PDP | MUST | MUST be digitally signed or MACed using JSON Web Signature | `AR-M02`, `AR-CD21` |
| R51 | 9.1.3 | PDP | MUST | MUST contain an `iss` (issuer) claim | `AR-M02`, `AR-CD22` |
| R52 | 9.1.3 | PEP | MUST | metadata values conveyed in the signed metadata MUST take precedence | `AR-CD20`, `AR-CD27` |
| R53 | 9.1.3 | PDP | SHOULD NOT | SHOULD NOT appear as a claim in the JWT | `AR-M02`, `AR-CD24` |
| R54 | 9.1.3 | PEP | RECOMMENDED | it is RECOMMENDED to reject any metadata in which this occurs | `AR-CD24` |
| R55 | 9.2 | PDP | MUST | MUST make a JSON document containing metadata ... available at a URL formed by inserting a well-known URI string | `c-6-2`, `c-6-6`, `AR-CD02` |
| R56 | 9.2.1 | PEP | MUST | MUST be queried using an HTTP GET request at the previously specified URL | `c-6-6`, `AR-CD01`, `AR-CD02`, `AR-CD15` |
| R57 | 9.2.2 | PDP | MUST | MUST use the HTTP status code `200` and a `Content-Type` of `application/json` | `c-6-2`, `AR-CD14`, `AR-CD15` |
| R58 | 9.2.2 | PDP | MUST | Its body MUST be a JSON object | `c-6-2`, `c-6-4`, `AR-CD14` |
| R59 | 9.2.2 | PEP | MUST | parameters in the response that are not understood by the PEP MUST be ignored | `AR-CD03` |
| R60 | 9.2.2 | PDP | MUST | Parameters that have no values MUST be omitted | `AR-M01` |
| R61 | 9.2.3 | PDP | MUST | The `policy_decision_point` value returned MUST be identical to the Policy Decision Point identifier | `c-6-3`, `AR-CD10`, `AR-CD23` |
| R62 | 9.2.3 | PEP | MUST NOT | If these values are not identical, the data contained in the response MUST NOT be used | `AR-CD10`, `AR-CD23` |
| R63 | 9.2.3 | PEP | MUST | The recipient MUST validate that any signed metadata was signed by a key belonging to the issuer | `AR-CD16`, `AR-CD21`, `AR-CD22`, `AR-CD25` |
| R64 | 9.2.3 | PEP | SHOULD | the recipient SHOULD treat this as an error condition | `AR-CD16`, `AR-CD21` |
| R65 | 10 | PDP | MUST | an HTTPS binding using JSON serialization which MUST be implemented by a compliant PDP | `c-5-1` |
| R66 | 10.1 | PEP | MUST | Requests MUST include a `Content-Type` header with the value `application/json` | `c-2-4-3`, `c-5-1`, `AR-T01`, `AR-T02`, `AR-T03`, `AR-CR01`, `AR-CB01`, `AR-CS01` |
| R67 | 10.1 | PEP | MUST | the request body for each endpoint MUST be a JSON object that conforms to the corresponding request structure | `c-2-4-4`, `c-2-4-5`, `c-2-4-6.subject`, `c-2-4-6.action-name`, `c-3-5-2`, `AR-J08`, `AR-F01`, `AR-F02`, `AR-F03`, `AR-F04`, `AR-F05`, `AR-F06`, `AR-F07`, `AR-F08`, `AR-F09`, `AR-F10`, `AR-F11`, `AR-F12`, `AR-B17`, `AR-B23`, `AR-B24`, `AR-S08`, `AR-P08`, `AR-P09`, `AR-CR01`, `AR-CB01` |
| R68 | 10.1 | PEP | MUST | The request URL MUST be the value of the corresponding endpoint parameter ... if it is provided | `AR-M03`, `AR-CE23`, `AR-CD01` |
| R69 | 10.1 | PEP | SHOULD | the URL SHOULD be formed by appending the default path | `AR-CR01`, `AR-CB01`, `AR-CS01`, `AR-CD04` |
| R70 | 10.1.1 | both | MUST | The top-level element of all request and response bodies MUST be a JSON object | `c-2-3-1`, `c-5-2`, `AR-J08`, `AR-J09`, `AR-J10`, `AR-J13`, `AR-CR01`, `AR-CE14`, `AR-CE15`, `AR-CE24`, `AR-CS10` |
| R71 | 10.1.1 | both | SHOULD | SHOULD also adhere to the security recommendations in JSON Payload Considerations | None: it points to Section 11.5, which is R83 to R87. |
| R72 | 10.1.1 | PDP | MUST | If a required attribute ... is omitted, the server MUST return a "Bad Request" error | `c-2-4-1.subject`, `c-2-4-1.action`, `c-2-4-1.resource`, `c-2-4-2.subject-type`, `c-2-4-2.subject-id`, `c-2-4-2.action-name`, `c-2-4-2.resource-type`, `c-2-4-2.resource-id`, `c-3-4-1`, `c-3-4-4`, `c-4-7-1.subject`, `c-4-7-1.resource`, `c-4-7-1.action`, `c-4-7-2.subject`, `c-4-7-2.resource`, `c-4-7-2.action`, `c-5-3`, `AR-J03`, `AR-B05`, `AR-B19`, `AR-B20`, `AR-B21`, `AR-B22`, `AR-S06`, `AR-S07`, `AR-T10` |
| R73 | 10.1.1 | both | MUST | receivers MUST ignore unknown fields present in request or response bodies | `c-2-2-8`, `c-2-2-9`, `c-5-5`, `AR-J02`, `AR-J03`, `AR-J04`, `AR-E07`, `AR-B08`, `AR-B09`, `AR-S10`, `AR-P12`, `AR-CE01`, `AR-CE12`, `AR-CS04`, `AR-CD03` |
| R74 | 10.1.1 | both | MUST NOT | MUST NOT assume a particular ordering of JSON object members | `AR-J01`, `AR-CE01` |
| R75 | 10.1.3 | PEP | RECOMMENDED | it is RECOMMENDED to use the HTTPS Header `X-Request-ID` | `c-2-5-1`, `c-2-5-2`, `AR-CR02` |
| R76 | 10.1.3 | PDP | MUST | the PDP MUST include a request identifier in the response | `c-2-5-1`, `c-5-4`, `AR-T05`, `AR-T06`, `AR-A04` |
| R77 | 10.1.3 | PDP | RECOMMENDED | It is RECOMMENDED to specify the request identifier using the HTTPS Response header `X-Request-ID` | `c-2-5-1`, `c-5-4` |
| R78 | 10.1.3 | PDP | MUST | the PDP MUST include the same identifier in the response to that request | `c-2-5-1`, `c-5-4`, `AR-T05`, `AR-T06`, `AR-T07`, `AR-A04`. Noted: `AR-CR03` |
| R79 | 11.1 | both | MUST | the connection between the PEP and the PDP MUST be secured | `c-5-1` (over plain `http` it passes with a note, for a server behind a proxy), `AR-CE27`, `AR-CD12`, `AR-CD19`, `AR-CD26`, `AR-CT01`, `AR-CT02`, `AR-CT03` |
| R80 | 11.2 | PDP | SHOULD | the PDP SHOULD authenticate the calling PEP | `AR-A01` |
| R81 | 11.3 | PDP | MUST | the resource server MUST respond with a 401 HTTP status code | `AR-A01`, `AR-A02`, `AR-A05` |
| R82 | 11.3 | PDP | SHOULD | SHOULD include the HTTP "WWW-Authenticate" response header field | `AR-A03` |
| R83 | 11.5 | both | SHOULD | SHOULD process and generate JSON payloads in a manner consistent with the I-JSON profile | None: its three parts are R84 to R86. |
| R84 | 11.5 | both | SHOULD | SHOULD ensure that: JSON text is encoded as UTF-8, and strings do not contain ... unpaired surrogates | `AR-J06`, `AR-J07`, `AR-J13`, `AR-CE17` |
| R85 | 11.5 | both | SHOULD | SHOULD ensure that: Numeric values do not exceed the magnitude or precision supported by IEEE 754 | Noted: `AR-J11` |
| R86 | 11.5 | both | SHOULD | SHOULD ensure that: Member names within a JSON object are unique after processing escape characters | `AR-J05`, `AR-B25`, `AR-CE13`, `AR-CB13`, `AR-CD18` |
| R87 | 11.5 | both | SHOULD | properties with a value of null SHOULD be omitted | `AR-J12`, `AR-B04`, `AR-E09` |
| R88 | 11.7 | PDP | SHOULD | The PDP SHOULD apply reasonable protections to avoid common attacks | `AR-J14`, `AR-J15`, `AR-B11`, `AR-CE25`, `AR-CE26`, `AR-CB12`, `AR-CS17`, `AR-CD17`, `AR-T11`, `AR-CT08`. Noted: `AR-CE18` |
| R89 | 12.3.2 | registrants | MUST | This name MUST begin with the colon (":") character | None: binds those who register a capability with IANA. |
| R90 | 12.4 | registrants | MUST | Sub-parameters MUST be specified in UTF-8, using standard URI encoding | None: as R89. |

## Statements without such a word

The text describes much of the interface in plain statements. These are the ones
that cases rest on.

| No. | Section | Binds | The text | Tested by |
| --- | --- | --- | --- | --- |
| N1 | 5.5 | PEP | If the PEP does not understand information in the `context` ... the PEP MAY choose to reject the decision | Noted: `AR-CE03` |
| N2 | 7.1 | PDP | If an `evaluations` array is NOT present or is empty, ... behaves in a backwards-compatible manner | `c-3-4-2`, `c-3-4-3`, `AR-B07`, `AR-B10`, `AR-B18`, `AR-B22` |
| N3 | 7.1 | PDP | These requests are independent from each other | None: the decisions of a batch are tested one by one, and an order of execution can't be seen from outside. |
| N4 | 7.1.1 | PDP | Any of these keys specified within an individual evaluation object overrides the corresponding top-level default | `c-3-2-1`, `c-3-2-2`, `c-3-2-3`, `c-3-2-4`, `c-3-2-5`, `c-3-2-6`, `c-3-2-7`, `AR-B01`, `AR-B02`, `AR-B03`, `AR-B04` |
| N5 | 7.1.2.1 | PDP | exactly one of the following values: `execute_all`, `deny_on_first_deny`, `permit_on_first_permit` | `c-3-5-2`, `AR-B09`, `AR-B12`, `AR-B13`, `AR-B14`, `AR-B16`, `AR-B17`, `AR-B18`, `AR-B21`, `AR-CB03`, `AR-CB04`. Noted: `c-3-5-1` |
| N6 | 7.2 | PDP | lists the decisions in the same order they were provided in the `evaluations` array in the request | `c-3-2-1`, `c-3-2-2`, `c-3-2-5`, `c-3-3-1`, `c-3-3-2`, `c-3-3-3`, `AR-B06`, `AR-B07`, `AR-CB02`, `AR-CB05`, `AR-CB06`, `AR-CB07`, `AR-CB08` |
| N7 | 7.2.1 | PDP | Decisions default to *closed* (i.e. `false`) | `AR-E06`, `AR-B15`, `AR-B16`, `AR-S12`, `AR-CB10` |
| N8 | 8.2, 8.2.1 | PDP | An opaque string value from the `next_token` ...; the maximum number of results to return | `c-4-5-1`, `c-4-5-2`, `AR-P01`, `AR-P03`, `AR-P05`, `AR-P07`, `AR-P08`, `AR-P09`, `AR-P10`, `AR-P11`, `AR-CS06` |
| N9 | 9.1.1 | PDP | the absence of any of these parameters is sufficient for the PEP to determine that the PDP is not capable | `c-6-4`, `AR-M03`, `AR-CD04` |
| N10 | 10.1 | PEP | All API requests within this binding are made via an HTTPS `POST` request | `AR-T04`, `AR-CR01`, `AR-CB01`, `AR-CS01`, `AR-T09`, `AR-T10` |
| N11 | 10.1 | PDP | A successful response is an HTTPS response with a status code of `200` and a `Content-Type` of `application/json` | `c-2-3-1`, `c-5-2`, `AR-CE04`, `AR-CE05`, `AR-CE20`, `AR-CE22`, `AR-CE23`, `AR-CE24`, `AR-CB11`, `AR-CS16`, `AR-CT04`, `AR-CT05`, `AR-CT06`, `AR-CT07` |
| N12 | 10.1.2 | PDP | they are unrelated to the outcome of an authorization decision and are distinct from it | `c-2-4-3`, `c-2-4-4`, `c-2-4-5`, `AR-T08`, `AR-E06`, `AR-CE20`, `AR-CE21`, `AR-CB11`, `AR-CS16` |
| N13 | 5.1 to 5.5 | both | `properties` and `context`: OPTIONAL. An object | `c-2-2-3`, `c-2-2-4`, `c-2-2-5`, `c-2-2-6`, `c-2-2-7`, `c-2-2-8`, `c-2-3-2`, `c-3-2-3`, `c-3-2-4`, `c-4-2-2`, `c-4-2-4`, `c-4-3-2`, `c-4-3-4`, `c-4-4-2`, `c-4-4-3`, `AR-F04`, `AR-F10`, `AR-F11`, `AR-F12`, `AR-E04`, `AR-E05`, `AR-E08`, `AR-S04`, `AR-CE16`, `AR-E09` |
| N14 | scenario 4.4 | PDP | the decisions that the fixture's policy gives | `c-2-2-1`, `c-2-2-2`, `c-2-2-3`, `c-2-2-4`, `c-2-2-5`, `c-2-2-6`, `c-2-2-7`, `c-2-6`, `c-3-2-2`, `c-3-2-5`, `AR-T07`, `AR-E01`, `AR-E02` |

## Beside the official suite

The OpenID Foundation's conformance suite (<https://gitlab.com/openid/conformance-suite>,
`src/main/java/net/openid/conformance/authzen`) tests a PDP against the same
text. It needs Java and a server of its own; this one runs with `cargo` alone,
and does not take its place.

The table has each case here whose subject one of its modules has too: all of
the working group's scenario, and part of our own. A case that is not in the
table is not in the official suite, as none of the client's is: it has no plan
for a PEP. A module's name is given without `authzen-pdp-` before it, and `*`
stands for `subject`, `resource` and `action`.

| Case | Module of the official suite |
| --- | --- |
| `c-2-2-1` | `evaluation-fixture-request-permit-decision` |
| `c-2-2-2` | `evaluation-fixture-request-deny-decision` |
| `c-2-2-3` | `evaluation-request-with-optional-context` |
| `c-2-2-4` | `evaluation-fixture-request-deny-based-on-properties` |
| `c-2-2-5` | `evaluation-fixture-request-permit-based-on-subject-properties` |
| `c-2-2-6` | `evaluation-fixture-request-permit-based-on-action-properties` |
| `c-2-2-7` | `evaluation-fixture-request-deny-based-on-action-properties` |
| `c-2-2-8` | `evaluation-request-with-additional-properties`, `evaluation-property-value-types-accepted` |
| `c-2-2-9` | `evaluation-unknown-top-level-fields-ignored` |
| `c-2-3-1` | `evaluation-fixture-request-permit-decision` |
| `c-2-3-2` | `evaluation-fixture-request-permit-decision` |
| `c-2-4-1.subject` | `evaluation-missing-subject` |
| `c-2-4-1.action` | `evaluation-missing-action` |
| `c-2-4-1.resource` | `evaluation-missing-resource` |
| `c-2-4-2.subject-type` | `evaluation-subject-missing-type` |
| `c-2-4-2.subject-id` | `evaluation-subject-missing-id` |
| `c-2-4-2.action-name` | `evaluation-action-missing-name` |
| `c-2-4-2.resource-type` | `evaluation-resource-missing-type` |
| `c-2-4-2.resource-id` | `evaluation-resource-missing-id` |
| `c-2-4-3` | `evaluation-reject-non-json-content-type`, `evaluations-reject-non-json-content-type`, `*-search-reject-non-json-content-type` |
| `c-2-4-4` | `evaluation-reject-malformed-json`, `evaluations-reject-malformed-json`, `*-search-reject-malformed-json` |
| `c-2-4-5` | `evaluation-reject-empty-body`, `evaluations-reject-empty-body`, `*-search-reject-empty-body` |
| `c-2-4-6.subject` | `evaluation-subject-is-string` |
| `c-2-4-6.action-name` | `evaluation-action-name-is-number` |
| `c-2-5-1` | `evaluation-x-request-id-echoed` |
| `c-2-5-2` | `evaluation-fixture-request-permit-decision` |
| `c-2-6` | `evaluation-idempotency`, `evaluations-idempotency`, `*-search-idempotency` |
| `c-3-2-1` | `evaluations-batch-request-with-evaluations-array` |
| `c-3-2-2` | `evaluations-batch-with-fixture-decisions-validated` |
| `c-3-2-3` | `evaluations-batch-with-properties-validated` |
| `c-3-2-4` | `evaluations-batch-with-subject-properties-validated` |
| `c-3-2-5` | `evaluations-batch-with-fully-specified-evaluations` |
| `c-3-2-6` | `evaluations-batch-with-context-inheritance` |
| `c-3-2-7` | `evaluations-batch-with-top-level-default-inheritance`, `evaluations-batch-override-replaces-default-entity` |
| `c-3-3-1` | `evaluations-batch-request-with-evaluations-array` |
| `c-3-3-2` | `evaluations-batch-with-fixture-decisions-validated` |
| `c-3-3-3` | `evaluations-batch-request-with-evaluations-array` |
| `c-3-3-4` | `evaluations-batch-request-with-evaluations-array` |
| `c-3-4-1` | `evaluations-incomplete-entity` |
| `c-3-4-2` | `evaluations-missing-evaluations-array-backward-compat` |
| `c-3-4-3` | `evaluations-empty-evaluations-array-backward-compat` |
| `c-3-4-4` | `evaluations-evaluation-level-errors` |
| `c-3-5-1` | `evaluations-deny-on-first-deny`, `evaluations-permit-on-first-permit` |
| `c-3-5-2` | `evaluations-unknown-semantic-value` |
| `c-4-2-1` | `subject-search-valid-subject-search-request-with-non-empty-results` |
| `c-4-2-2` | `subject-search-subject-search-with-context` |
| `c-4-2-3` | `subject-search-extra-subject-id-ignored` |
| `c-4-2-4` | `subject-search-subject-search-with-resource-properties` |
| `c-4-3-1` | `resource-search-valid-resource-search-request-with-non-empty-results` |
| `c-4-3-2` | `resource-search-resource-search-with-context` |
| `c-4-3-3` | `resource-search-extra-resource-id-ignored` |
| `c-4-3-4` | `resource-search-resource-search-with-subject-properties` |
| `c-4-4-1` | `action-search-valid-action-search-request-with-non-empty-results` |
| `c-4-4-2` | `action-search-action-search-with-context` |
| `c-4-4-3` | `action-search-action-search-with-properties` |
| `c-4-5-1` | `*-search-request-with-page-limit` |
| `c-4-5-2` | `*-search-request-with-page-limit` |
| `c-4-5-3` | `*-search-request-with-page-limit` |
| `c-4-5-4` | `*-search-request-with-page-limit` |
| `c-4-6-1.action` | `action-search-unknown-entity-identifier` |
| `c-4-6-1.resource` | `resource-search-unknown-entity-identifier` |
| `c-4-6-1.subject` | `subject-search-unknown-entity-identifier` |
| `c-4-6-2.subject` | `subject-search-unknown-entity-type` |
| `c-4-6-2.resource` | `resource-search-unknown-entity-type` |
| `c-4-6-2.action` | `action-search-unknown-entity-type` |
| `c-4-7-1.subject` | `subject-search-missing-action` |
| `c-4-7-1.resource` | `resource-search-missing-subject` |
| `c-4-7-1.action` | `action-search-missing-resource` |
| `c-4-7-2.subject` | `subject-search-resource-missing-id` |
| `c-4-7-2.resource` | `resource-search-subject-missing-id` |
| `c-4-7-2.action` | `action-search-subject-missing-id` |
| `c-5-1` | `evaluation-fixture-request-permit-decision` |
| `c-5-2` | `evaluation-fixture-request-permit-decision` |
| `c-5-3` | `evaluation-missing-subject`, `evaluations-missing-subject`, `*-search-missing-subject` |
| `c-5-4` | `evaluation-x-request-id-echoed`, `evaluations-x-request-id-echoed`, `*-search-x-request-id-echoed` |
| `c-5-5` | `evaluation-unknown-top-level-fields-ignored`, `evaluations-unknown-top-level-fields-ignored`, `*-search-unknown-top-level-fields-ignored` |
| `c-6-2` | `discovery` |
| `c-6-3` | `discovery` |
| `c-6-4` | `discovery` |
| `c-6-6` | `discovery` |
| `AR-T01` | `evaluation-accept-content-type-with-charset`, `evaluations-accept-content-type-with-charset`, `*-search-accept-content-type-with-charset` |
| `AR-T02` | `evaluation-reject-missing-content-type`, `evaluations-reject-missing-content-type`, `*-search-reject-missing-content-type` |
| `AR-T04` | `evaluation-reject-get-method`, `evaluation-reject-put-method`, `evaluations-reject-get-method`, `evaluations-reject-put-method`, `*-search-reject-get-method`, `*-search-reject-put-method` |
| `AR-J01` | `evaluation-member-order-not-assumed` |
| `AR-J02` | `evaluation-unknown-subject-fields-ignored`, `evaluation-unknown-action-fields-ignored`, `evaluation-unknown-resource-fields-ignored`, `evaluation-unknown-top-level-fields-ignored`, `evaluations-unknown-top-level-fields-ignored`, `*-search-unknown-top-level-fields-ignored` |
| `AR-J09` | `evaluation-reject-top-level-array`, `evaluations-reject-top-level-array`, `*-search-reject-top-level-array` |
| `AR-F01` | `evaluation-subject-is-string` |
| `AR-F02` | `evaluation-action-is-string` |
| `AR-F03` | `evaluation-resource-is-string` |
| `AR-F04` | `evaluation-context-is-string` |
| `AR-F07` | `evaluation-action-name-is-number` |
| `AR-F10` | `evaluation-subject-properties-is-string` |
| `AR-A01` | `evaluation-missing-credentials-returns-401`, `evaluation-unauthenticated-request-accepted`, `evaluations-missing-credentials-returns-401`, `evaluations-unauthenticated-request-accepted`, `*-search-missing-credentials-returns-401`, `*-search-unauthenticated-request-accepted` |
| `AR-A02` | `evaluation-invalid-credentials-returns-401`, `evaluations-invalid-credentials-returns-401`, `*-search-invalid-credentials-returns-401` |
| `AR-A03` | `evaluation-missing-credentials-returns-401`, `evaluations-missing-credentials-returns-401`, `*-search-missing-credentials-returns-401` |
| `AR-E05` | `evaluation-property-value-types-accepted` |
| `AR-B01` | `evaluations-batch-with-top-level-default-inheritance`, `evaluations-per-eval-overrides-default` |
| `AR-B02` | `evaluations-batch-override-replaces-default-entity` |
| `AR-B03` | `evaluations-batch-with-context-inheritance` |
| `AR-B08` | `evaluations-unknown-evaluation-fields-ignored` |
| `AR-B09` | `evaluations-unknown-option-ignored` |
| `AR-B12` | `evaluations-execute-all-explicit`, `evaluations-default-semantic-continues-after-deny` |
| `AR-B13` | `evaluations-deny-on-first-deny`, `evaluations-deny-on-first-deny-without-denial` |
| `AR-B14` | `evaluations-permit-on-first-permit`, `evaluations-permit-on-first-permit-without-permit` |
| `AR-B19` | `evaluations-missing-subject`, `evaluations-missing-action` |
| `AR-B20` | `evaluations-incomplete-entity`, `evaluations-subject-missing-type` |
| `AR-B23` | `evaluations-evaluations-is-object`, `evaluations-evaluation-is-string`, `evaluations-options-is-string` |
| `AR-B24` | `evaluations-subject-is-string`, `evaluations-action-is-string`, `evaluations-resource-is-string`, `evaluations-context-is-string`, `evaluations-action-name-is-number` |
| `AR-S01` | `subject-search-denied-subject-excluded` |
| `AR-S02` | `resource-search-denied-resource-excluded` |
| `AR-S03` | `action-search-denied-action-excluded` |
| `AR-S04` | `*-search-*-search-with-context` |
| `AR-S05` | `*-search-results-evaluate-to-permit` |
| `AR-S06` | `*-search-missing-subject`, `*-search-missing-action`, `*-search-missing-resource` |
| `AR-S07` | `*-search-subject-missing-type`, `*-search-subject-missing-id`, `*-search-action-missing-name`, `*-search-resource-missing-type`, `*-search-resource-missing-id` |
| `AR-S08` | `*-search-subject-is-string`, `*-search-action-is-string`, `*-search-resource-is-string`, `*-search-context-is-string`, `*-search-action-name-is-number`, `*-search-subject-id-is-number` |
| `AR-S10` | `action-search-extra-action-ignored` |
| `AR-P01` | `*-search-request-with-page-limit` |
| `AR-P02` | `*-search-changed-page-entity`, `*-search-changed-page-parameters` |
| `AR-P12` | `*-search-unknown-page-fields-ignored` |
| `AR-P13` | `*-search-request-with-page-limit` |
| `AR-M01` | `discovery` |
| `AR-M02` | `discovery` |
| `AR-M04` | `discovery` |
| `AR-E09` | `evaluation-null-property-value-accepted` |

The two differ in these places:

- **Short-circuit** (7.1.2.1). The official suite requires the answer to end with
  the deciding evaluation, by its own profile. No sentence of the text does, so
  a longer answer is a warning here (`AR-B13`, `AR-B14`).
- **Signed metadata** (9.1.3). The official suite verifies the signature, the
  issuer and the times with a key set that it is given. `AR-M02` looks at the form
  alone, and needs no key.
- **Searches** (8.4 to 8.6). The official suite asks for the fixture's entities
  among the results and lets others be there, as `c-4-…` does. `AR-S01` to
  `AR-S03` ask for exactly the entities that this suite's own table permits.
- **Mutual TLS** (11.2). The official suite can authenticate by a client
  certificate; this one sends an `Authorization` header or other headers.

## Ambiguities

Where the text is open or contradicts itself, a conforming implementation may
take any of the readings listed. The suite accepts each of them, says in a note
which one it saw, and fails only what no reading allows, unless it says
otherwise here. "The scenario" is the working group's certification scenario.
A number like #763 is an issue at github.com/openid/authzen, where the working
group answers questions on the text. Its errata are #792, merged on 3 December
2026. Neither is part of the published text.

The Final text alone decides whether a case can fail. What only the errata
require is a warning at most (`AR-P02`), or a note.

1. **The words themselves.** The text never says that MUST and SHOULD are to be
   read as in BCP 14 (RFC 2119 and RFC 8174); the scenario does so for itself.
   The suite reads them so in the text too.
2. **Which semantics a server must have** (7.1.2.1). "This specification
   supports three evaluation semantics" can mean that every server has all
   three, or that a client may ask for them. The scenario asks for `execute_all`
   alone, and for a 400 to any that a server lacks. The suite warns of a 400 to
   the other two (`AR-B13`, `AR-B14`).
3. **Whether a short-circuited answer is cut** (7.1.2.1, 7.2). The examples end
   it with the deciding evaluation; no sentence says that it must end there. An
   answer that goes on to the last evaluation is a warning (`AR-B13`, `AR-B14`),
   and a client may meet either (`AR-CB03`, `AR-CB04`). So "as many decisions as
   evaluations" in the scenario's Section 6.3.1 holds for `execute_all` alone.
4. **An evaluation that lacks a required member** (7.2.1 against 10.1.1). By
   7.2.1 an error in one evaluation is a deny in its place; by 10.1.1 a request
   without a required attribute has a 400. The scenario decides for a 400 to
   the whole request, under every semantic, and so does the suite (`c-3-4-1`,
   `AR-B19` to `AR-B21`).
   The working group has answered the same (openid/authzen#763).
5. **An evaluation that fails on the server** (7.1.2.1, 7.2.1, 10.1.2). "Any
   failure can be denoted by `"decision": false`" is no MUST. In a batch, a deny
   in its place is expected and a 5xx for the whole is a warning (`AR-B15`). A
   single evaluation may have either (`AR-E06`). A permit is a failure in both.
6. **An endpoint that the metadata doesn't name** (9.1.1 against 10.1). By 9.1.1
   its absence tells the client that the server is not capable of it; by 10.1
   the client SHOULD then use the default path. A client may do either
   (`AR-CD04`). The server suite takes 9.1.1: it doesn't run the cases of an API
   that the metadata leaves out.
   The errata (#792) keep the default path for a PDP that has no metadata.
7. **`capabilities` or `supported_capabilities`** (9.1.2 against 8.2.1). The
   parameter defined and registered is `capabilities`; 8.2.1 speaks of
   `supported_capabilities`. The suite reads `capabilities`.
8. **The limit on later pages** (8.2, 8.2.1 against 8.2.3). Every value but the
   token MUST stay as it was, but in the text's own example the second request
   leaves the limit out. The working group has answered that the limit is
   repeated (#764), and the errata mend the example. By the Final text a server
   may accept or refuse a request without it (`AR-P06`). A client must repeat it
   (`AR-CS02`).
9. **A page without `next_token`** (8.2.2 against 8.3). `next_token` is REQUIRED,
   but the example in 8.3 has a page with `count` and `total` alone. A server
   must give it; a client may take such a page for the last, or for an error
   (`AR-CS05`).
10. **An unknown member of `page`** (8.2.1 against 10.1.1). Such a key needs a
    specification and a capability. That binds who sends it; receivers MUST
    ignore unknown fields, so a refusal is a failure (`AR-P12`).
11. **The body of an error** (10.1.2 against 10.1.1). It is "an error message
    string", but the top level of all response bodies MUST be a JSON object. A
    plain text, a JSON string and a JSON object are all accepted (`AR-T08`).
12. **How the request identifier comes back** (10.1.3). To give it back is a
    MUST, to use `X-Request-ID` for it only RECOMMENDED. No other carrier can be
    tested, so the suite asks for the header, as the scenario does (5.5.1), and
    on refusals and 401 as well.
13. **`null` in place of an optional object** (5.1 to 5.4, 11.5). `null` is no
    object, and it SHOULD be left out to avoid just this doubt. A server may
    refuse it or take the member for absent (`AR-J12`). In a batch it may refuse
    the request, use the default, or deny that evaluation, and a note says which
    (`AR-B04`). For a required member `null` has a 400 (`AR-F01` to `AR-F09`).
14. **An incomplete default that no evaluation uses** (7.1.1 against 10.1.1).
    Accepted or refused (`AR-B05`).
15. **An `id` to be ignored that is no string** (8.4.1, 8.5.1). Ignored as it
    MUST be, or refused as a wrong type (`AR-S09`).
16. **`evaluations` sent to the API for one** (6.1, 7.1). There it is an unknown
    field, and the top-level request is answered; a server that knows what it
    means may refuse it, as the caller expects something else (`AR-E07`).
17. **An unknown semantic without evaluations** (7.1, 7.1.2). The request is then
    a single evaluation, in which `options` is unknown, or it is a batch request
    with a wrong option (`AR-B18`). The same holds for a known semantic that the
    server lacks (`AR-B10`).
18. **Empty strings.** They are strings, so an empty `id` is there; a server may
    also hold it for no identifier. It may refuse it, and must not permit
    anything by it (`AR-F13`). An empty semantic is none of the three values, or none
    given (`AR-B17` warns if it is accepted). An empty page token may give the first page or a
    refusal (`AR-P10`).
    The errata allow no empty type, id or name (#781).
19. **A limit of 0** (8.2.1). It is a non-negative integer, so it is allowed, and
    asks for no results; with results left, the token can't be empty
    (`AR-P07`). A refusal is a warning.
20. **A wrong type** (10.1, 10.1.1, 10.1.2). The 400 is a MUST only for what is
    omitted. The scenario asks for it for a wrong type as well (5.4.6), and so
    does the suite, for every member (`AR-F01` to `AR-F12`, `AR-B23`, `AR-B24`,
    `AR-S08`). For a page it only warns, as a server that doesn't page may pass
    it over (`AR-P08`, `AR-P09`).
21. **"Identical" identifiers** (9.2.3). Compared as strings: a slash at the end
    makes another identifier (`c-6-3`, `AR-CD10`).
22. **Words from another document.** "Resource identifier" and "protected
    resource" in 9.1.3, 9.2.1, 9.2.2 and 11.3 have no meaning here; the suite
    reads them as the Policy Decision Point and its identifier.
23. **"And/or query components, if any"** (9.2). An identifier has no query
    (9.1.1), so only a path is moved behind the well-known string (`AR-CD02`).
24. **Two members of one name** (11.5). Names SHOULD be unique; what a receiver
    does if they are not is unsaid. The suite expects a refusal and only warns
    without one (`AR-J05`, `AR-B25`, `AR-CE13`, `AR-CB13`, `AR-CD18`).
25. **Half a surrogate pair, text that is not UTF-8, numbers beyond a double**
    (11.5). As above for the first two (`AR-J06`, `AR-J07`, `AR-CE17`). A number
    beyond a double may be refused or read (`AR-J11`).
26. **A permit with a context that the client doesn't understand** (5.5). It may
    go forward, or the client may reject it (`AR-CE03`).
27. **`action` in an action search** (8.6.1). It "is omitted", and unknown fields
    are ignored. Ignored is expected, a refusal is a warning (`AR-S10`).
    The working group reads it so too (#766).
28. **Whether a client may follow a redirect** (9.2.1, 10.1). The text is silent.
    A success is status 200 and the request goes to the endpoint's own URL, so a
    permit that came by a redirect is a failure (`AR-CE23`). For metadata it is
    a warning, and a failure only if it leads to a permit (`AR-CD15`).
29. **`https` for the endpoints in the metadata** (9.1.1, 11.1). Only the
    identifier is said to be an https URL. The scenario asks the same of every
    endpoint (9.5), and 11.1 asks for a secured connection; so does the suite
    (`c-6-3`, `c-6-4`, `AR-CD12`).
30. **The properties of what is searched** (8.4.1, 8.5.1). A search may carry
    `properties` for the entity it looks for. Whether they are a filter is
    unsaid, and the suite sends none.
31. **A changed request with a page token** (8.2). The client MUST NOT change it, and
    the server SHOULD return an error. The errata have a MUST there too (#775).
    By the Final text a page for a changed request is a warning (`AR-P02`).
32. **Whether an empty `X-Request-ID`, or two, are an identifier** (10.1.3).
    Unsaid; the suite sends neither.
33. **`null` as a property's value** (5.1.1, 11.5). The sender SHOULD leave it
    out; what a receiver does is unsaid. The working group has answered that it
    MUST be accepted, and may be taken for absent (#779). A refusal is a warning
    (`AR-E09`).
34. **A method other than POST** (10.1). The rule is on the request. 400 and 405
    are expected, and any other answer is a warning (`AR-T04`).
35. **The last page** (8.2.2, 8.2.3). Whether an answer to a request with a token
    may leave `page` out is unsaid. The working group has answered that the last
    page has it, with an empty token (#764), and the suite asks for that
    (`AR-P01`).
36. **Where the metadata's required values are** (9.1.1, 9.1.3). Signed metadata
    may hold them as claims; the text doesn't say that the plain members may then
    be left out. The suite wants them plain, as the working group does (#804).
37. **Signed metadata that doesn't hold** (9.1.3, 9.2.3). A client SHOULD take it
    for an error. One that goes on with the plain values has a warning, one that
    uses the claims a failure (`AR-CD21` to `AR-CD25`). How a client gets the
    issuer's keys is not in the text; the suite hands them over. The text asks
    for no `exp`. A client may use metadata without one or refuse it, which is
    noted (`AR-CD27`). It may not go on with the plain values.
38. **A top-level decision beside `evaluations`** (7.2). It "can be ignored". A
    client that takes it for an error has a warning, and one that permits by it
    a failure (`AR-CB09`).
