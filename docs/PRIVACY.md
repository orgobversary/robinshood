# Privacy

Targets and relevant options may be sent to selected providers. Providers may
retain requests and observe the connection's source address. Review the module's
source and terms before running it against personal data.

Cases and opt-in cache entries live on disk. Restrict access to the case root,
exports, and backups. Older case files and cache entries may contain historical
credentials. Sensitive-field redaction is applied when cases are read by
Robinshood, while original case files remain available for operator review.
Rotate exposed credentials and review independently copied records.

Use `robinshood prune-cases --days 30` to preview old case records. Add
`--apply` to remove the reported records. Eligibility uses the latest
case-file modification time. The case identity, independent exports, backups,
and cache entries have separate lifecycles.
