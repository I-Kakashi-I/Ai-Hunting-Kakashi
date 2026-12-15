# Comment un Path Traversal m'a permis de remporter 2 500 $ en Bug Bounty

- source: `medium`
- date: 2026-12-01

**source:** medium
**date:** 2026-12-01
**url:** https://medium.com/%40cha0by3/comment-un-path-traversal-ma-permis-de-remporter-2-500-en-bug-bounty-9ecf18e4ab68
**entry point:** /static/ route of an Express.js app served by express.static (send package)
**precondition:** unauthenticated; the /static/ error response leaks the absolute filesystem path
**trust boundary:** static-file root vs the application/container filesystem above it
**bypass:** request /static;/..%2fpackage.json — Express strips the /static mount prefix leaving ;/../package.json, send URL-decodes %2f, and path normalization treats ";" as a valid segment, resolving .. against the static root; the path.startsWith(root) check still passes because the normalized path lands inside the container root (newsroom/package.json) and the file is served with 200
**proof method:** read package.json (internal Consul IP, employee name), README.md (internal CI/CD and deployment URLs), idl/main.thrift (internal Thrift RPC schema), internal npm package source, and the application source; $2,500 bounty
**fp trap:** a verbose error leaking a path is only information disclosure — the traversal that actually serves files outside the static root is the finding; one ".." level was the limit here, so map exactly which files are reachable
**chain opportunity:** path traversal -> internal network map (Consul IP, CI/CD URLs, Thrift schema, CMS API URL) -> source-code review for the next bug; test ;, %2f, %5c and encoded-dot variants on every express.static mount
**tags:** path-traversal, express, medium
