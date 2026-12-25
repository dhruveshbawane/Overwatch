    /* ==========================================================
       FINDING DATA
    ========================================================== */

    const findings =
        JSON.parse(
            document.getElementById(
                "findings-data"
            ).textContent
        );


    /* ==========================================================
       THEME
    ========================================================== */

    const body =
        document.body;


    const themeButton =
        document.getElementById(
            "themeButton"
        );


    const themeMenu =
        document.getElementById(
            "themeMenu"
        );


    function markCurrentTheme() {

        document
            .querySelectorAll(
                "[data-theme-choice]"
            )
            .forEach(
                function (button) {

                    button.setAttribute(
                        "aria-pressed",
                        String(
                            button.dataset.themeChoice ===
                            (body.dataset.theme || "light")
                        )
                    );

                }
            );

    }


    markCurrentTheme();


    function applyTheme(
        theme
    ) {

        body.dataset.theme =
            theme;

        markCurrentTheme();


        try {

            localStorage.setItem(
                "overwatch-theme",
                theme
            );

        } catch (error) {

            // Storage is blocked, so the theme lasts for this visit only.

        }

    }


    function setThemeMenu(
        open
    ) {

        themeMenu.classList.toggle(
            "open",
            open
        );


        themeButton.setAttribute(
            "aria-expanded",
            String(open)
        );

    }


    themeButton.addEventListener(
        "click",
        function () {

            setThemeMenu(
                !themeMenu.classList.contains(
                    "open"
                )
            );

        }
    );


    document
        .querySelectorAll(
            "[data-theme-choice]"
        )
        .forEach(
            function (button) {

                button.addEventListener(
                    "click",
                    function () {

                        applyTheme(
                            this.dataset
                                .themeChoice
                        );


                        setThemeMenu(false);

                    }
                );

            }
        );


    document.addEventListener(
        "click",
        function (event) {

            if (
                !event.target.closest(
                    ".theme-wrap"
                )
            ) {

                setThemeMenu(false);

            }

        }
    );


    /* ==========================================================
       FINDING EXPLORER
    ========================================================== */

    const searchInput =
        document.getElementById(
            "searchInput"
        );


    const hostFilter =
        document.getElementById(
            "hostFilter"
        );


    const severityFilter =
        document.getElementById(
            "severityFilter"
        );


    const resetButton =
        document.getElementById(
            "resetButton"
        );


    const pageSizeSelect =
        document.getElementById(
            "pageSizeSelect"
        );


    const findingBody =
        document.getElementById(
            "findingBody"
        );


    const resultStatus =
        document.getElementById(
            "resultStatus"
        );


    const pageStatus =
        document.getElementById(
            "pageStatus"
        );


    const previousButton =
        document.getElementById(
            "previousButton"
        );


    const nextButton =
        document.getElementById(
            "nextButton"
        );


    // Missing when no finding is on the CISA list.
    const kevFilter =
        document.getElementById(
            "kevFilter"
        );


    const sortSelect =
        document.getElementById(
            "sortSelect"
        );


    const sortDirection =
        document.getElementById(
            "sortDirection"
        );


    let knownExploitedOnly =
        false;


    function setKnownExploitedOnly(
        value
    ) {

        knownExploitedOnly =
            value;

        kevFilter?.setAttribute(
            "aria-pressed",
            String(value)
        );

    }


    let filteredFindings =
        [...findings];


    let currentPage =
        1;


    let pageSize =
        25;


    let sortKey =
        "Priority Score";


    let sortDescending =
        true;

    function updateSortIndicators() {

    document
        .querySelectorAll(
            ".sort-button"
        )
        .forEach(
            function (button) {

                const isActive =
                    button.dataset.sort
                    === sortKey;

                button.classList.toggle(
                    "active",
                    isActive
                );

                button.classList.toggle(
                    "asc",
                    isActive &&
                    !sortDescending
                );

                button.classList.toggle(
                    "desc",
                    isActive &&
                    sortDescending
                );


                const header =
                    button.closest(
                        "th"
                    );


                if (isActive) {

                    header.setAttribute(
                        "aria-sort",
                        sortDescending
                            ? "descending"
                            : "ascending"
                    );

                } else {

                    header.removeAttribute(
                        "aria-sort"
                    );

                }

            }
        );


    // Phones and tablets sort with this list instead of the header.
    sortSelect.value =
        sortKey;

    sortDirection.textContent =
        sortDescending
            ? "\u2193"
            : "\u2191";

    sortDirection.setAttribute(
        "aria-label",
        sortDescending
            ? "Sorted high to low. Switch to low to high."
            : "Sorted low to high. Switch to high to low."
    );

}


    function normalize(
        value
    ) {

        if (
            value === null ||
            value === undefined
        ) {

            return "";

        }


        return String(
            value
        )
        .toLowerCase()
        .trim();

    }


    function displayValue(
        value
    ) {

        if (
            value === null ||
            value === undefined
        ) {

            return "N/A";

        }


        const valueString =
            String(
                value
            )
            .trim();


        if (
            !valueString ||
            [
                "nan",
                "none",
                "null",
                "n/a"
            ].includes(
                valueString.toLowerCase()
            )
        ) {

            return "N/A";

        }


        return valueString;

    }


    function escapeHtml(
        value
    ) {

        return displayValue(
            value
        )

        .replaceAll(
            "&",
            "&amp;"
        )

        .replaceAll(
            "<",
            "&lt;"
        )

        .replaceAll(
            ">",
            "&gt;"
        )

        .replaceAll(
            '"',
            "&quot;"
        )

        .replaceAll(
            "'",
            "&#039;"
        );

    }


    const kevBadge =
        '<span class="kev-badge" title="Known to be exploited in real attacks (CISA)">KEV</span>';


    // The two tables show scores in the same format, such as 10.0.
    function formatScore(
        value
    ) {

        return typeof value === "number"
            ? value.toFixed(1)
            : value;

    }


    const severityRank = {
        critical: 4,
        high: 3,
        medium: 2,
        low: 1,
        info: 0
    };


    // Returns null for missing values, which always sort last.
    function sortValue(
        row,
        key
    ) {

        const value =
            row[key];


        if (
            key === "Severity"
        ) {

            return severityRank[
                normalize(
                    value
                )
            ] ?? null;

        }


        if (
            [
                "Priority Score",
                "Plugin ID",
                "CVSS",
                "VPR",
                "EPSS",
                "Asset Criticality"
            ].includes(
                key
            )
        ) {

            const number =
                Number(
                    value
                );


            return Number.isNaN(
                number
            )
                ? null
                : number;

        }


        return normalize(
            value
        );

    }


    function populateHosts() {

        const hosts =
            [
                ...new Set(
                    findings.map(
                        row =>
                            row["Hostname"]
                    )
                )
            ]

            .filter(Boolean)

            .sort(
                function (
                    a,
                    b
                ) {

                    return normalize(
                        a
                    ).localeCompare(
                        normalize(
                            b
                        )
                    );

                }
            );


        hosts.forEach(
            function (host) {

                const option =
                    document.createElement(
                        "option"
                    );


                option.value =
                    host;


                option.textContent =
                    host;


                hostFilter.appendChild(
                    option
                );

            }
        );

    }


    function getFilteredFindings() {

        const search =
            normalize(
                searchInput.value
            );


        const host =
            hostFilter.value;


        const severity =
            severityFilter.value;


        return findings.filter(
            function (
                finding
            ) {

                const searchable = [

                    finding["Hostname"],

                    finding["Plugin ID"],

                    finding["Vulnerability"],

                    finding["CVEs"],

                    finding["CWE"],

                    finding["Platform"],

                    finding["Solution"]

                ]

                .map(
                    normalize
                )

                .join(" ");


                const matchesSearch =
                    !search ||
                    searchable.includes(
                        search
                    );


                const matchesHost =
                    !host ||
                    finding["Hostname"]
                    === host;


                const matchesSeverity =
                    !severity ||
                    finding["Severity"]
                    === severity;


                const matchesExploited =
                    !knownExploitedOnly ||
                    finding["KEV"].length > 0;


                return (
                    matchesSearch &&
                    matchesHost &&
                    matchesSeverity &&
                    matchesExploited
                );

            }
        );

    }


    function renderTable() {

        filteredFindings =
            getFilteredFindings();


        filteredFindings.sort(
            function (
                a,
                b
            ) {

                const first =
                    sortValue(
                        a,
                        sortKey
                    );


                const second =
                    sortValue(
                        b,
                        sortKey
                    );


                if (
                    first === null ||
                    second === null
                ) {

                    return (
                        (first === null) -
                        (second === null)
                    );

                }


                if (
                    first <
                    second
                ) {

                    return sortDescending
                        ? 1
                        : -1;

                }


                if (
                    first >
                    second
                ) {

                    return sortDescending
                        ? -1
                        : 1;

                }


                return 0;

            }
        );


        const totalPages =
            Math.max(
                1,
                Math.ceil(
                    filteredFindings.length
                    / pageSize
                )
            );


        if (
            currentPage >
            totalPages
        ) {

            currentPage =
                totalPages;

        }


        const start =
            (
                currentPage
                - 1
            )
            * pageSize;


        const pageRows =
            filteredFindings.slice(
                start,
                start + pageSize
            );


        findingBody.innerHTML =
            "";


        pageRows.forEach(
            function (
                finding
            ) {

                const originalIndex =
                    findings.indexOf(
                        finding
                    );


                const row =
                    document.createElement(
                        "tr"
                    );


                const severity =
                    normalize(
                        finding["Severity"]
                    );


                row.innerHTML = `

                    <td class="cell-host">

                        <strong>
                            ${escapeHtml(
                                finding["Hostname"]
                            )}
                        </strong>


                    </td>


                    <td data-label="Plugin">

                        ${escapeHtml(
                            finding["Plugin ID"]
                        )}

                    </td>


                    <td class="cell-severity">

                        <span
                            class="
                                severity
                                severity-${severity}
                            "
                        >

                            ${escapeHtml(
                                finding["Severity"]
                            )}

                        </span>

                    </td>


                    <td class="cell-platform">

                        <span class="platform">

                            ${escapeHtml(
                                finding["Platform"]
                            )}

                        </span>

                    </td>


                    <td class="cell-name">
                        ${escapeHtml(
                            finding["Vulnerability"]
                        )}
                        ${finding["KEV"].length ? kevBadge : ""}
                    </td>


                    <td data-label="CVSS">

                        ${escapeHtml(
                            formatScore(
                                finding["CVSS"]
                            )
                        )}

                    </td>


                    <td data-label="VPR">

                        ${escapeHtml(
                            formatScore(
                                finding["VPR"]
                            )
                        )}

                    </td>


                    <td data-label="EPSS">

                        ${escapeHtml(
                            finding["EPSS"]
                        )}

                    </td>


                    <td class="priority" data-label="Priority">

                        ${escapeHtml(
                            finding["Priority Score"]
                        )}

                    </td>


                    <td class="cell-details">

                        <button
                            class="view-button"
                            data-finding-index="${originalIndex}"
                            aria-label="View details: ${escapeHtml(
                                finding["Vulnerability"]
                            )}"
                        >
                            <span class="long-label">View </span>details
                        </button>

                    </td>

                `;


                findingBody.appendChild(
                    row
                );

            }
        );


        if (
            !pageRows.length
        ) {

            findingBody.innerHTML = `

                <tr class="empty-row">

                    <td colspan="10">
                        No findings match your search or filters.
                    </td>

                </tr>

            `;

        }


        const showingStart =
            filteredFindings.length
                ? start + 1
                : 0;


        const showingEnd =
            Math.min(
                start + pageSize,
                filteredFindings.length
            );

        resultStatus.textContent =
            filteredFindings.length
                ? `Showing ${showingStart}\u2013${showingEnd} of ${filteredFindings.length} findings`
                : "0 findings";

        pageStatus.textContent =
            `Page ${currentPage} of ${totalPages}`;


        previousButton.disabled =
            currentPage <= 1;


        nextButton.disabled =
            currentPage >= totalPages;

    }


    document
            .querySelectorAll(
                ".sort-button"
            )
            .forEach(
                function (button) {

                    button.addEventListener(
                        "click",
                        function () {

                            const key =
                                this.dataset.sort;


                            if (
                                sortKey === key
                            ) {

                                sortDescending =
                                    !sortDescending;

                            } else {

                                sortKey =
                                    key;

                                sortDescending =
                                    true;

                            }


                            currentPage =
                                1;


                            updateSortIndicators();

                            renderTable();

                        }
                    );

                }
            );


    sortSelect.addEventListener(
        "change",
        function () {

            sortKey =
                this.value;

            sortDescending =
                true;

            currentPage =
                1;

            updateSortIndicators();
            renderTable();

        }
    );


    sortDirection.addEventListener(
        "click",
        function () {

            sortDescending =
                !sortDescending;

            currentPage =
                1;

            updateSortIndicators();
            renderTable();

        }
    );


    kevFilter?.addEventListener(
        "click",
        function () {

            setKnownExploitedOnly(
                !knownExploitedOnly
            );

            currentPage =
                1;

            renderTable();

        }
    );


    searchInput.addEventListener(
        "input",
        function () {

            currentPage =
                1;


            renderTable();

        }
    );


    hostFilter.addEventListener(
        "change",
        function () {

            currentPage =
                1;


            renderTable();

        }
    );


    severityFilter.addEventListener(
        "change",
        function () {

            currentPage =
                1;


            renderTable();

        }
    );


    pageSizeSelect.addEventListener(
        "change",
        function () {

            pageSize =
                Number(
                    this.value
                );


            currentPage =
                1;


            renderTable();

        }
    );


    resetButton.addEventListener(
        "click",
        function () {

            setKnownExploitedOnly(
                false
            );

            searchInput.value =
                "";


            hostFilter.value =
                "";


            severityFilter.value =
                "";


            pageSize =
                25;


            pageSizeSelect.value =
                "25";


            sortKey =
                "Priority Score";


            sortDescending =
                true;


            currentPage =
                1;


            updateSortIndicators();

            renderTable();

        }
    );


    // A new page starts at its first finding, not where the last one ended.
    function showResultsStart() {

        document
            .getElementById(
                "findingResults"
            )
            .scrollIntoView({
                behavior: "instant",
                block: "start"
            });

    }


    previousButton.addEventListener(
        "click",
        function () {

            if (
                currentPage > 1
            ) {

                currentPage--;

                renderTable();
                showResultsStart();

            }

        }
    );


    nextButton.addEventListener(
        "click",
        function () {

            const totalPages =
                Math.max(
                    1,
                    Math.ceil(
                        filteredFindings.length
                        / pageSize
                    )
                );


            if (
                currentPage <
                totalPages
            ) {

                currentPage++;

                renderTable();
                showResultsStart();

            }

        }
    );


    /* ==========================================================
       FINDING DETAILS
    ========================================================== */

    const detailsModal =
        document.getElementById(
            "detailsModal"
        );


    const modalTitle =
        document.getElementById(
            "modalTitle"
        );


    const modalBody =
        document.getElementById(
            "modalBody"
        );


    const closeModal =
        document.getElementById(
            "closeModal"
        );


    let focusBeforeModal =
        null;


    // Fields without a value are left out.
    function detailItem(
        label,
        value
    ) {

        if (
            displayValue(
                value
            ) === "N/A"
        ) {
            return "";
        }


        return `
            <div class="detail-item">
                <dt class="detail-label">${escapeHtml(label)}</dt>
                <dd class="detail-value">${escapeHtml(value)}</dd>
            </div>
        `;

    }


    function detailBlock(
        heading,
        content
    ) {

        return `
            <section class="detail-block">
                <h3>${heading}</h3>
                ${content}
            </section>
        `;

    }


    // Scan text separates paragraphs with a blank line.
    function paragraphs(
        text
    ) {

        return displayValue(
            text
        )
        .split(
            /\n\s*\n/
        )
        .map(
            part =>
                `<p>${escapeHtml(part)}</p>`
        )
        .join("");

    }


    function formatYesNo(
        value
    ) {

        return {
            true: "Yes",
            false: "No"
        }[
            normalize(
                value
            )
        ] || value;

    }


    function formatDate(
        value
    ) {

        const date =
            new Date(
                `${String(value).replaceAll("/", "-")}T00:00:00Z`
            );


        return Number.isNaN(
            date.getTime()
        )
            ? value
            : date.toLocaleDateString(
                "en-GB",
                {
                    day: "numeric",
                    month: "short",
                    year: "numeric",
                    timeZone: "UTC"
                }
            );

    }


    // Windows updates can cover hundreds of CVEs, so long lists fold up.
    function cveList(
        value
    ) {

        const cves =
            displayValue(
                value
            )
            .split(
                /,\s*/
            );

        const visible =
            4;


        const show =
            list =>
                list
                .map(
                    cve =>
                        `<span class="cve">${escapeHtml(cve)}</span>`
                )
                .join(", ");


        if (
            cves.length <= visible + 2
        ) {
            return show(
                cves
            );
        }


        return `
            ${show(cves.slice(0, visible))}
            <details class="cve-more">
                <summary>Show ${cves.length - visible} more</summary>
                ${show(cves.slice(visible))}
            </details>
        `;

    }


    function knownExploitedNote(
        entries
    ) {

        if (!entries.length) {
            return "";
        }


        return detailBlock(
            "Known Exploitation",
            `<div class="kev-note">
                <p>
                    Attackers have used ${entries.length === 1 ? "this flaw" : "these flaws"} in real
                    incidents, according to the CISA Known Exploited Vulnerabilities catalog.
                </p>
                <ul>
                    ${entries.map(entry => `
                        <li>
                            <strong>${escapeHtml(entry.cve)}</strong>
                            ${escapeHtml(entry.name)}
                            <span>Added ${escapeHtml(formatDate(entry.added))}</span>
                        </li>
                    `).join("")}
                </ul>
            </div>`
        );

    }


    function referenceList(
        finding
    ) {

        const links =
            [
                ...finding["References"]
            ];


        if (
            finding["KEV"].length
        ) {
            links.push(
                "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
            );
        }


        if (!links.length) {
            return "";
        }


        return detailBlock(
            "References",
            `<ul class="reference-list">
                ${links.map(link => `
                    <li>
                        <a
                            href="${escapeHtml(link)}"
                            target="_blank"
                            rel="noopener noreferrer"
                        >${escapeHtml(
                            link.replace(
                                /^https?:\/\/(www\.)?|\/$/g,
                                ""
                            )
                        )}</a>
                    </li>
                `).join("")}
            </ul>`
        );

    }


    // The page behind the dialog stays still. Fixing the body in place
    // also works on iOS, which ignores "overflow: hidden".
    let lockedScroll =
        0;


    function lockPage() {

        lockedScroll =
            window.scrollY;

        const scrollbar =
            window.innerWidth -
            document.documentElement.clientWidth;

        body.style.top =
            `-${lockedScroll}px`;

        body.style.borderRight =
            `${scrollbar}px solid transparent`;

        body.classList.add(
            "page-locked"
        );

    }


    function unlockPage() {

        body.classList.remove(
            "page-locked"
        );

        body.style.top =
            "";

        body.style.borderRight =
            "";

        window.scrollTo({
            top: lockedScroll,
            behavior: "instant"
        });

    }


    function openFinding(
        finding
    ) {

        modalTitle.textContent =
            displayValue(
                finding["Vulnerability"]
            );


        document.getElementById(
            "modalBadges"
        ).innerHTML = `
            <span class="severity severity-${normalize(finding["Severity"])}">
                ${escapeHtml(finding["Severity"])}
            </span>
            ${finding["KEV"].length ? kevBadge : ""}
            <span class="priority-badge">
                Priority <strong>${escapeHtml(finding["Priority Score"])}</strong> of 12
            </span>
        `;


        const hasCves =
            displayValue(
                finding["CVEs"]
            ) !== "N/A";


        modalBody.innerHTML = `

            <dl class="finding-identity">
                <div>
                    <dt>Affected asset</dt>
                    <dd>
                        ${escapeHtml(finding["Hostname"])}
                        <span class="platform">${escapeHtml(finding["Platform"])}</span>
                    </dd>
                </div>
                <div>
                    <dt>Plugin ID</dt>
                    <dd>${escapeHtml(finding["Plugin ID"])}</dd>
                </div>
                ${hasCves ? `
                    <div class="identity-cve">
                        <dt>CVE</dt>
                        <dd>${cveList(finding["CVEs"])}</dd>
                    </div>
                ` : ""}
            </dl>

            ${detailBlock(
                "Vulnerability Description",
                paragraphs(finding["Description"])
            )}

            ${detailBlock(
                "Recommended Remediation",
                paragraphs(finding["Solution"])
            )}

            ${knownExploitedNote(finding["KEV"])}

            ${detailBlock(
                "Technical Details",
                `<dl class="detail-grid">
                    ${detailItem("CVSS", formatScore(finding["CVSS"]))}
                    ${detailItem("CVSS Version", finding["CVSS Version"])}
                    ${detailItem("VPR", formatScore(finding["VPR"]))}
                    ${detailItem("EPSS", finding["EPSS"])}
                    ${detailItem("Asset Criticality", finding["Asset Criticality"])}
                    ${detailItem("Plugin Family", finding["Plugin Family"])}
                    ${detailItem("Port", finding["Port"])}
                    ${detailItem("Protocol", finding["Protocol"])}
                    ${detailItem("CWE", finding["CWE"])}
                    ${detailItem("Exploit Available", formatYesNo(finding["Exploit Available"]))}
                    ${detailItem("Exploited By Malware", formatYesNo(finding["Exploited By Malware"]))}
                    ${detailItem("Exploit Maturity", finding["Exploit Maturity"])}
                    ${detailItem("CISA Due Date", formatDate(finding["CISA Known Exploited"]))}
                </dl>`
            )}

            ${referenceList(finding)}

        `;


        // Move keyboard focus into the dialog, and remember where it was.
        focusBeforeModal =
            document.activeElement;


        if (
            !detailsModal.classList.contains(
                "open"
            )
        ) {
            lockPage();
        }


        detailsModal.classList.add(
            "open"
        );


        modalBody.scrollTop =
            0;


        closeModal.focus({
            focusVisible: false
        });

    }


    function closeFinding() {

        if (
            !detailsModal.classList.contains(
                "open"
            )
        ) {
            return;
        }


        detailsModal.classList.remove(
            "open"
        );


        unlockPage();


        focusBeforeModal?.focus({
            focusVisible: false,
            preventScroll: true
        });

    }


    // Both tables use the same View details buttons.
    document.addEventListener(
        "click",
        function (
            event
        ) {

            const button =
                event.target.closest(
                    ".view-button"
                );


            if (!button) {

                return;

            }


            const index =
                Number(
                    button.dataset
                        .findingIndex
                );


            const finding =
                findings[index];


            if (finding) {

                openFinding(
                    finding
                );

            }

        }
    );


    closeModal.addEventListener(
        "click",
        function () {

            closeFinding();

        }
    );


    detailsModal.addEventListener(
        "click",
        function (
            event
        ) {

            if (
                event.target ===
                detailsModal
            ) {

                closeFinding();

            }

        }
    );


    document.addEventListener(
        "keydown",
        function (
            event
        ) {

            if (
                event.key ===
                "Escape"
            ) {

                closeFinding();

                setThemeMenu(false);

            }


            // Keep Tab inside the open dialog.
            if (
                event.key === "Tab" &&
                detailsModal.classList.contains(
                    "open"
                )
            ) {

                const controls =
                    [
                        ...detailsModal.querySelectorAll(
                            "button, a[href], summary"
                        )
                    ];

                const first =
                    controls[0];

                const last =
                    controls[controls.length - 1];

                const outside =
                    !detailsModal.contains(
                        document.activeElement
                    );


                if (
                    event.shiftKey &&
                    (outside || document.activeElement === first)
                ) {

                    event.preventDefault();
                    last.focus();

                } else if (
                    !event.shiftKey &&
                    (outside || document.activeElement === last)
                ) {

                    event.preventDefault();
                    first.focus();

                }

            }

        }
    );


    /* ==========================================================
       DASHBOARD NAVIGATION
    ========================================================== */

    function navigateToExplorer(
        severityTarget = "",
        hostTarget = "",
        exploitedOnly = false
    ) {

        setKnownExploitedOnly(
            exploitedOnly
        );

        searchInput.value = "";

        hostFilter.value = hostTarget;

        severityFilter.value = severityTarget;

        sortKey = "Priority Score";
        sortDescending = true;
        currentPage = 1;

        updateSortIndicators();

        renderTable();

        const explorer =
            document.getElementById(
                "finding-explorer"
            );

        if (explorer) {

            explorer.scrollIntoView({
                behavior: "smooth",
                block: "start"
            });
        }
    }


    document
        .querySelectorAll(
            "[data-summary-filter]"
        )
        .forEach(
            function (card) {

                card.addEventListener(
                    "click",
                    function (event) {

                        event.preventDefault();

                        navigateToExplorer(
                            this.dataset.summaryFilter || "",
                            ""
                        );

                        window.history.replaceState(
                            null,
                            "",
                            "#finding-explorer"
                        );

                    }
                );

            }
        );


    document
        .querySelectorAll(
            "[data-host-target]"
        )
        .forEach(
            function (hostLink) {

                hostLink.addEventListener(
                    "click",
                    function (event) {

                        event.preventDefault();

                        navigateToExplorer(
                            "",
                            this.dataset.hostTarget || ""
                        );

                        window.history.replaceState(
                            null,
                            "",
                            "#finding-explorer"
                        );

                    }
                );

            }
        );


    document
        .getElementById(
            "kevLink"
        )
        ?.addEventListener(
            "click",
            function () {

                navigateToExplorer(
                    "",
                    "",
                    true
                );

            }
        );


    // Phones and tablets first show half of the priority list.
    document
        .getElementById(
            "showAllPriority"
        )
        .addEventListener(
            "click",
            function () {

                document
                    .getElementById(
                        "top-priority"
                    )
                    .classList.add(
                        "show-all"
                    );

            }
        );


    // Mark the section being read in the phone and tablet navigation.
    const sectionLinks =
        [
            ...document.querySelectorAll(
                ".section-nav a"
            )
        ];


    function markCurrentSection() {

        const passed =
            sectionLinks.filter(
                function (link) {

                    return document
                        .querySelector(
                            link.hash
                        )
                        .getBoundingClientRect()
                        .top < 120;

                }
            );

        const current =
            passed[passed.length - 1] ||
            sectionLinks[0];


        sectionLinks.forEach(
            function (link) {

                if (link === current) {
                    link.setAttribute(
                        "aria-current",
                        "true"
                    );
                } else {
                    link.removeAttribute(
                        "aria-current"
                    );
                }

            }
        );

    }


    window.addEventListener(
        "scroll",
        markCurrentSection,
        { passive: true }
    );


    markCurrentSection();


    /* ==========================================================
       AUTHOR PROFILE

       The browser opens and closes the menu, also with Escape or a
       click outside. On wide screens it opens under the mouse pointer
       or with keyboard focus too, and a click then keeps it open.
    ========================================================== */

    const contactButton =
        document.getElementById("contactButton");

    const contactMenu =
        document.getElementById("contactMenu");

    const pagination =
        document.querySelector(".pagination");

    const wideScreen =
        window.matchMedia("(min-width: 821px)");

    const contactParts =
        [contactButton, contactMenu];

    let contactTimer;
    let contactPinned = false;
    let contactClosedAt = 0;


    function contactIsOpen() {

        return contactMenu.matches(":popover-open");

    }


    function closeContact() {

        if (contactIsOpen()) {
            contactMenu.hidePopover();
        }

    }


    contactButton.addEventListener(
        "pointerenter",
        function (event) {

            clearTimeout(contactTimer);

            if (wideScreen.matches && event.pointerType === "mouse") {
                contactTimer = setTimeout(
                    function () {
                        if (!contactIsOpen()) {
                            contactMenu.showPopover();
                        }
                    },
                    90
                );
            }

        }
    );


    contactMenu.addEventListener(
        "pointerenter",
        () => clearTimeout(contactTimer)
    );


    contactButton.addEventListener(
        "focus",
        function () {

            // Closing returns the focus here, which must not open it again.
            if (
                wideScreen.matches &&
                contactButton.matches(":focus-visible") &&
                Date.now() - contactClosedAt > 300 &&
                !contactIsOpen()
            ) {
                contactMenu.showPopover();
            }

        }
    );


    contactButton.addEventListener(
        "click",
        function (event) {

            clearTimeout(contactTimer);

            if (wideScreen.matches && contactIsOpen() && !contactPinned) {
                event.preventDefault();
            }

            contactPinned = !contactPinned;

        }
    );


    contactParts.forEach(
        function (part) {

            part.addEventListener(
                "pointerleave",
                function (event) {

                    if (!wideScreen.matches || event.pointerType !== "mouse") {
                        return;
                    }

                    clearTimeout(contactTimer);

                    contactTimer = setTimeout(
                        function () {
                            if (!contactPinned) {
                                closeContact();
                            }
                        },
                        240
                    );

                }
            );


            part.addEventListener(
                "focusout",
                function (event) {

                    const next = event.relatedTarget;

                    if (
                        wideScreen.matches &&
                        next &&
                        !contactParts.some(item => item.contains(next))
                    ) {
                        closeContact();
                    }

                }
            );

        }
    );


    contactMenu.addEventListener(
        "beforetoggle",
        function (event) {

            const open = event.newState === "open";

            contactButton.setAttribute("aria-expanded", String(open));

            if (!open) {
                contactPinned = false;
                contactClosedAt = Date.now();
            }

        }
    );


    contactMenu.addEventListener(
        "click",
        function (event) {

            if (event.target.closest("a")) {
                closeContact();
            }

        }
    );


    function keepPaginationClear() {

        const button = contactButton.getBoundingClientRect();
        const pages = pagination.getBoundingClientRect();

        contactButton.classList.toggle(
            "over-pagination",
            pages.right > button.left &&
            pages.bottom > button.top &&
            pages.top < button.bottom
        );

    }


    ["scroll", "resize"].forEach(
        function (type) {

            window.addEventListener(
                type,
                function () {
                    closeContact();
                    keepPaginationClear();
                },
                { passive: true }
            );

        }
    );


    /* ==========================================================
       INITIAL RENDER
    ========================================================== */

    populateHosts();

    updateSortIndicators();

    renderTable();

    keepPaginationClear();
