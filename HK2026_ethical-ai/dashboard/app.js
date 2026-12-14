const select = (id) => document.getElementById(id);
const format = new Intl.NumberFormat();
function element(tag, content, className) {
    const node = document.createElement(tag);
    node.textContent = content;
    if (className) node.className = className;
    return node;
}
async function api(path, options) {
    const response = await fetch("/api" + path, options);
    const data = await response.json();
    if (!response.ok) {
        const detail = typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail ?? data);
        throw new Error(detail || "HTTP " + response.status);
    }
    return data;
}
async function refresh() {
    const state = select("connection");
    try {
        const [health, storage, integrity] = await Promise.all([
            api("/health"), api("/storage/status"), api("/integrity/status")
        ]);
        state.textContent = "Backend " + health.status + " · " + new Date(health.timestamp).toLocaleTimeString();
        state.className = health.status === "healthy" ? "good" : "bad";
        select("services").replaceChildren(...Object.entries(health.dependencies).map(([name, service]) => {
            const card = element("div", "", "card");
            card.append(element("strong", name.toUpperCase()), element("small", service.status,
                service.status === "healthy" ? "good" : "bad"));
            if (service.latency_ms != null) card.append(element("small", service.latency_ms + " ms"));
            return card;
        }));
        select("archives").replaceChildren(...Object.entries(storage.nodes).map(([name, node]) => {
            const row = document.createElement("tr");
            const fields = [name.toUpperCase(), node.healthy ? "Available" : "Unavailable", format.format(node.object_count),
                format.format(node.size_bytes) + " B", node.replication_lag_seconds.toFixed(2) + " s",
                node.object_lock_mode ?? "Versioned"];
            row.append(...fields.map((value) => element("td", value)));
            return row;
        }));
        select("integrity").textContent = format.format(integrity.open_incidents) + " open integrity incidents · " +
            format.format(integrity.restorations) + " restorations";
    } catch (error) {
        state.textContent = error.message;
        state.className = "bad";
    }
}
function headers(values, token = false) {
    const result = {};
    if (token && values.get("token")) result.Authorization = "Bearer " + values.get("token");
    if (values.get("a")) result["X-HK-Approval-A"] = values.get("a");
    if (values.get("b")) result["X-HK-Approval-B"] = values.get("b");
    return result;
}
function clearSecrets(form) {
    for (const input of form.querySelectorAll('input[type="password"]')) input.value = "";
}
function submit(id, operation, render) {
    const form = select(id);
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        const values = new FormData(form);
        const output = select(id === "search" ? "evidence" : id + "-result");
        const buttons = [...form.querySelectorAll("button")];
        buttons.forEach((button) => button.disabled = true);
        output.hidden = false;
        output.textContent = "Working…";
        try {
            const result = await operation(values, event.submitter);
            if (render) render(output, result);
            else output.textContent = result === null ? "Cancelled." : JSON.stringify(result, null, 2);
        } catch (error) {
            output.textContent = error.message;
        } finally {
            clearSecrets(form);
            buttons.forEach((button) => button.disabled = false);
        }
    });
}
submit("search", (values) => api("/forensics/search?" + new URLSearchParams({q: values.get("q"), page: values.get("page")}), {
    headers: {...headers(values), "X-HK-Role": "investigator", "X-HK-Case-ID": values.get("case"),
        "X-HK-Reason": values.get("reason")}
}), (output, result) => {
    output.replaceChildren(...result.results.map((item) => {
        const article = document.createElement("article");
        article.append(element("h3", item.log.log_id), element("p", "Batch " + item.custody.batch_id),
            element("p", "Merkle proof: " + (item.merkle_proof.valid ? "valid" : "invalid") +
                " · Replicas: " + (item.custody.storage_nodes.join(", ") || "pending")),
            element("pre", item.log.content));
        const details = document.createElement("details");
        details.append(element("summary", "Proof and custody record"), element("pre",
            JSON.stringify({merkle: item.merkle_proof, custody: item.custody}, null, 2)));
        article.append(details);
        return article;
    }));
});
submit("ingest", async (values) => {
    const file = values.get("batch");
    if (file.size > 20 * 1024 * 1024) throw new Error("Batch exceeds the size limit.");
    const response = await api("/ingest/batch", {method: "POST", body: file});
    refresh();
    return response;
});
submit("verify", (values) => api("/integrity/verify", {method: "POST", headers: headers(values, true)}));
submit("privacy", (values, button) => {
    const subject = encodeURIComponent(values.get("subject").trim());
    if (!subject) throw new Error("Enter a subject ID.");
    if (button?.value !== "erase") return api("/privacy/status/" + subject);
    for (const name of ["token", "a", "b"]) {
        if (!values.get(name)) throw new Error("Enter the jury token and both approvals.");
    }
    if (!confirm("Permanently erase the decryption key for this subject?")) return null;
    return api("/privacy/erase/" + subject, {method: "POST", headers: headers(values, true)});
});
submit("audit", (values) => {
    const params = new URLSearchParams({page: values.get("page")});
    for (const filter of ["action", "result"]) {
        if (values.get(filter)) params.set(filter, values.get(filter));
    }
    return api("/audit/access?" + params, {headers: {"X-HK-Role": "investigator"}});
});
select("refresh").addEventListener("click", refresh);
refresh();
setInterval(refresh, 15000);
