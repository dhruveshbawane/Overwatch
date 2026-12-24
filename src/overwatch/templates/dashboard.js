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


    function applyTheme(
        theme
    ) {

        body.dataset.theme =
            theme;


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

            }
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


                return (
                    matchesSearch &&
                    matchesHost &&
                    matchesSeverity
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
                            View details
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
            `Showing ${showingStart}\u2013${showingEnd} of ${filteredFindings.length} findings`;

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


    previousButton.addEventListener(
        "click",
        function () {

            if (
                currentPage > 1
            ) {

                currentPage--;

                renderTable();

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


    function detailItem(
        label,
        value
    ) {

        return `

            <div class="detail-item">

                <span class="detail-label">
                    ${escapeHtml(
                        label
                    )}
                </span>


                <div class="detail-value">
                    ${escapeHtml(
                        value
                    )}
                </div>

            </div>

        `;

    }


    function openFinding(
        finding
    ) {

        modalTitle.textContent =
            displayValue(
                finding[
                    "Vulnerability"
                ]
            );


        modalBody.innerHTML = `

            <div class="detail-grid">

                ${detailItem(
                    "Hostname",
                    finding["Hostname"]
                )}

                ${detailItem(
                    "Platform",
                    finding["Platform"]
                )}

                ${detailItem(
                    "Plugin ID",
                    finding["Plugin ID"]
                )}

                ${detailItem(
                    "Severity",
                    finding["Severity"]
                )}

                ${detailItem(
                    "CVSS",
                    formatScore(
                        finding["CVSS"]
                    )
                )}

                ${detailItem(
                    "CVSS Version",
                    finding["CVSS Version"]
                )}

                ${detailItem(
                    "VPR",
                    formatScore(
                        finding["VPR"]
                    )
                )}

                ${detailItem(
                    "EPSS",
                    finding["EPSS"]
                )}

                ${detailItem(
                    "Asset Criticality",
                    finding["Asset Criticality"]
                )}

                ${detailItem(
                    "Priority Score",
                    finding["Priority Score"]
                )}

                ${detailItem(
                    "Plugin Family",
                    finding["Plugin Family"]
                )}

                ${detailItem(
                    "Port",
                    finding["Port"]
                )}

                ${detailItem(
                    "Protocol",
                    finding["Protocol"]
                )}

                ${detailItem(
                    "Exploit Available",
                    finding[
                        "Exploit Available"
                    ]
                )}

                ${detailItem(
                    "Exploited By Malware",
                    finding[
                        "Exploited By Malware"
                    ]
                )}

                ${detailItem(
                    "CISA Known Exploited",
                    finding[
                        "CISA Known Exploited"
                    ]
                )}

                ${detailItem(
                    "Exploit Maturity",
                    finding[
                        "Exploit Maturity"
                    ]
                )}

                ${detailItem(
                    "CVE",
                    finding["CVEs"]
                )}

                ${detailItem(
                    "CWE",
                    finding["CWE"]
                )}

            </div>


            <div class="detail-block">

                <h3>
                    Description
                </h3>

                <p>
                    ${escapeHtml(
                        finding[
                            "Description"
                        ]
                    )}
                </p>

            </div>


            <div class="detail-block">

                <h3>
                    Remediation
                </h3>

                <p>
                    ${escapeHtml(
                        finding[
                            "Solution"
                        ]
                    )}
                </p>

            </div>

        `;


        detailsModal.classList.add(
            "open"
        );


        // Move keyboard focus into the dialog, and remember where it was.
        focusBeforeModal =
            document.activeElement;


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


            // Close is the dialog's only control, so Tab stays on it.
            if (
                event.key === "Tab" &&
                detailsModal.classList.contains(
                    "open"
                )
            ) {

                event.preventDefault();

                closeModal.focus();

            }

        }
    );


    /* ==========================================================
       DASHBOARD NAVIGATION
    ========================================================== */

    function navigateToExplorer(
        severityTarget = "",
        hostTarget = ""
    ) {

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


    /* ==========================================================
       INITIAL RENDER
    ========================================================== */

    populateHosts();

    updateSortIndicators();

    renderTable();
