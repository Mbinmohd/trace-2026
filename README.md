# TRACE / 2026
A local-first, interactive personal archive and selective-disclosure proof lab.

## Run
Serve this folder over HTTPS or localhost. For local use:
`python3 -m http.server 8080`
Open http://localhost:8080.

## Explore
Switch between the radial archive and timeline. Filter and search traces. Edit your own records in Archive Studio and save locally. Choose which are shareable. Export a portable checksum-verified capsule or a public HTML edition with only approved records.

The proof lab uses SHA-256, 128-bit per-record random salts, domain-separated Merkle nodes and a root binding the tree count. It proves a selected record's inclusion relative to a known snapshot root. The demo includes fictional examples clearly separated from the archive. Select different shareable traces against the same sealed root; manipulate a title to see verification fail. No blockchain, authorship, or timestamp is claimed.

There are no external dependencies, analytics, or API keys. Data in this public starter is generalized from 2026 planning and discussion themes; it does not allege completed projects. Dates marked approximate are not precise event timestamps. The participant authorized publication of a generalized public edition. Dates use month-level precision and reflections are AI-assisted. Never upload confidential notes to a public static website.

## AI assistance
Developed with ChatGPT coding, design and documentation assistance under participant direction. The entrant is responsible for final review, originality and contest submission.

## Security limitations
A hash or proof establishes consistency with a reference root, not ownership or authenticity. Public preview hides unapproved records on-screen; it does not remove data from a hosted source bundle. Public HTML export physically excludes unapproved records. For any public repository, include only explicitly approved starter records.
