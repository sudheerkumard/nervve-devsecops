// Fixture for engine/myelin_engine/rules/sast/javascript_search_query.yaml (opengrep --test).
const PROJECT = "OPS";

async function byProject(client, project) {
  // ruleid: nervve.js.jql-cql-injection
  return client.issueSearch.searchForIssuesUsingJql({ jql: `project = "${project}" ORDER BY created` });
}

async function filtered(axios, base, args) {
  const scoped = `(${args.jql}) AND project in (OPS)`;
  // ruleid: nervve.js.jql-cql-injection
  return axios.get(base + "/rest/api/3/search/jql", { params: { jql: scoped, maxResults: 50 } });
}

function pages(params, space) {
  // ruleid: nervve.js.jql-cql-injection
  params.set("cql", "type = page and space = " + space);
  return params;
}

async function fixedQuery(client) {
  // ok: nervve.js.jql-cql-injection
  return client.issueSearch.searchForIssuesUsingJql({ jql: `project = ${PROJECT} AND status = Open` });
}

async function escaped(client, project) {
  // ok: nervve.js.jql-cql-injection
  return client.issueSearch.searchForIssuesUsingJql({ jql: `project = "${escapeJql(project)}"` });
}

async function fromConfig(client, config) {
  // ok: nervve.js.jql-cql-injection
  return client.issueSearch.searchForIssuesUsingJql({ jql: `project = ${config.projectKey}` });
}

async function callerQuery(client, jql) {
  // ok: nervve.js.jql-cql-injection
  return client.issueSearch.searchForIssuesUsingJql({ jql });
}

function unrelated(log, project) {
  // ok: nervve.js.jql-cql-injection
  log.info(`searching ${project}`);
}

async function mixed(client, config, args) {
  // ruleid: nervve.js.jql-cql-injection
  return client.issueSearch.searchForIssuesUsingJql({ jql: `project = ${config.projectKey} AND text ~ "${args.text}"` });
}
