# Privacy

Targets and relevant options may be sent to selected providers. Providers may
retain requests and observe the connection's source address. Review the module's
source and terms before running it against personal data.

`github_user_lookup` sends one supplied login to GitHub, subject to shared
retries. New findings retain the profile URL, login, account type and any
validated public identifier, repository count and account creation time.
Name, company, location, email, blog and biography are excluded from new
findings. Older case files can still contain previously recorded profile data.
The execution context bypasses the HTTP cache for username modules. For
other eligible modules the opt-in cache can retain complete responses
separately from the filtered case records.

`software_pypi` sends only the selected project and optional version as query
inputs. Use public identifiers. Private package names can reveal internal
projects. Findings omit author details, descriptions, dependency URLs and
project links. An eligible cached response can still contain these fields.
Use `--no-cache` to avoid a local response copy on that run.

Crossref receives the supplied DOI or membership ID. A title or publisher
name can contain personal information. Findings omit author lists, contacts,
abstracts and links. The optional response cache can retain these fields.

Owned-service monitoring contacts the configured HTTPS host directly or
through the configured proxy. The host, selected path, status, timing and
available certificate dates can identify a service. The monitor omits
response bodies, cookie values, certificate names and redirect destinations.
For all modules the runner and HTTP contact log retain the exception class
and omit details of remote protocol and invalid URL errors that may contain
untrusted header values.

Document inspection omits the local path, member names and content from case
records. A digest can still identify a known document or link repeated
observations. The path may appear in shell history or process listings.
Choose a case slug without personal information.

Run comparisons print redacted finding values, source hosts, case slugs,
run IDs and file line numbers. Keep terminal captures and redirected output
as private as the case files. The comparison omits full options, provider
payloads and diagnostics. Matching redacted values can hide differences.

Analytics profiles omit finding values. Optional Parquet exports include
redacted values and run IDs, which can still identify people and services.
They omit raw records, request paths, contact logs, options and error text.
A finding value may itself be a URL. Store outputs outside version control.

Standalone Markdown and GraphML reports include the case slug, run IDs,
timestamps, source hosts and redacted finding values. They omit target
fields, source paths, labels, contacts, errors, options and raw data.
Treat values as sensitive and untrusted. Use a private offline viewer
and delete report copies separately when retention ends.

Cases and opt-in cache entries live on disk. Restrict access to the case root,
exports, and backups. Older case files and cache entries may contain historical
credentials. Sensitive-field redaction is applied when cases are read by
Robinshood, while original case files remain available for operator review.
Rotate exposed credentials and review independently copied records.

Use `robinshood prune-cases --days 30` to preview old case records. Add
`--apply` to remove the reported records. Eligibility uses the latest
case-file modification time. The case identity, independent exports, backups,
and cache entries have separate lifecycles.
