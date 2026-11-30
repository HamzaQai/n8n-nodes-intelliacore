import type {
  IAuthenticateGeneric,
  ICredentialTestRequest,
  ICredentialType,
  INodeProperties,
} from "n8n-workflow";

export class IntelliacoreApi implements ICredentialType {
  name = "intelliacoreApi";
  displayName = "Intelliacore API";
  documentationUrl = "https://intelliacore.fr/offre/";

  properties: INodeProperties[] = [
    {
      displayName: "API Key",
      name: "apiKey",
      type: "string",
      typeOptions: {
        password: true,
      },
      default: "",
      placeholder: "afip_...",
      description:
        "Intelliacore API key (generate a free 500-check/mo Sandbox key in 10s at https://intelliacore.fr/offre/). Optional for Inspect Invoice/RIB and Inspect Email (.EML).",
    },
    {
      displayName: "Base URL",
      name: "baseUrl",
      type: "string",
      default: "https://api.intelliacore.fr",
      description: "Intelliacore API base URL",
    },
  ];

  authenticate: IAuthenticateGeneric = {
    type: "generic",
    properties: {
      headers: {
        "X-API-Key": "={{$credentials.apiKey}}",
      },
    },
  };

  test: ICredentialTestRequest = {
    request: {
      baseURL: "={{$credentials.baseUrl}}",
      url: "/api/v1/self-serve/explorer",
      qs: {
        q: "bnp-paribas",
      },
      method: "GET",
    },
  };
}
