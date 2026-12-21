# Fixture for engine/myelin_engine/rules/sast/python_search_query.yaml (opengrep --test).
import re

PROJECT = "OPS"


def by_project(jira, project):
    # ruleid: nervve.python.jql-cql-injection
    return jira.search_issues(f'project = "{project}" ORDER BY created')


def by_text(client, text: str, limit: int = 20):
    query = 'text ~ "' + text + '"'
    # ruleid: nervve.python.jql-cql-injection
    return client.jql(query, limit=limit)


def filtered(session, base, jql: str, allowed: str = "OPS"):
    # The caller's query is wrapped in an allow-list, and "x) OR (project = HR" gets out of it.
    scoped = f"({jql}) AND project in ({allowed})"
    # ruleid: nervve.python.jql-cql-injection
    return session.get(base + "/rest/api/3/search/jql", params={"jql": scoped})


def pages(confluence, space):
    # ruleid: nervve.python.jql-cql-injection
    return confluence.cql("space = '{}' and type = page".format(space))


def pages_by_title(confluence, title):
    # ruleid: nervve.python.jql-cql-injection
    return confluence.search(cql='title ~ "%s"' % title)


def fixed_query(jira):
    # ok: nervve.python.jql-cql-injection
    return jira.search_issues(f"project = {PROJECT} AND status = Open")


def by_number(jira, sprint: int):
    # ok: nervve.python.jql-cql-injection
    return jira.search_issues(f"sprint = {sprint}")


def escaped(jira, project):
    safe = project.replace("\\", "\\\\").replace('"', '\\"')
    # ok: nervve.python.jql-cql-injection
    return jira.search_issues(f'project = "{safe}"')


def caller_query(jira, jql):
    # ok: nervve.python.jql-cql-injection
    return jira.search_issues(jql)


def unrelated(log, project):
    # ok: nervve.python.jql-cql-injection
    log.info(f"searching {project}")
