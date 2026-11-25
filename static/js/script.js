function toggleSidebar() {
    const sidebar = document.getElementById("sidebar");

    if (sidebar) {
        sidebar.classList.toggle("sidebar-open");
    }
}

function filterTable() {
    const input = document.getElementById("tableSearch");
    const table = document.getElementById("dataTable");

    if (!input || !table) {
        return;
    }

    const searchText = input.value.toLowerCase();

    table.querySelectorAll("tbody tr").forEach(row => {
        row.style.display = row.innerText
            .toLowerCase()
            .includes(searchText) ? "" : "none";
    });
}