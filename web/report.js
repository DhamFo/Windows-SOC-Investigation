const data = window.INCIDENT_DATA

const container = document.getElementById("incident-container")

function createElement(tag, className, content){
    const element = document.createElement(tag)

    if(className){
        element.className = className
    }

    if(content != undefined){
        element.textContent = content
    }

    return element
}

function addInfo(parent, label, value){

    const item = createElement("div")

    const heading = createElement("strong", "", label)
    const content = createElement("p", "", value || "Not availalbe")

    item.appendChild(heading)
    item.appendChild(content)

    parent.appendChild(item)
}

function displaySummary(){

    const incidents = data.incidents;

    const counts = {
        CRITICAL: 0,
        HIGH: 0,
        MEDIUM: 0,
        LOW: 0
    };

    incidents.forEach(incident => {
        if(counts[incident.severity] != undefined)
            counts[incident.severity]++
    })

    document.getElementById("generated-time").textContent = "Report generated: " + data.generated_at;

    document.getElementById("total-incidents").textContent = incidents.length;

    document.getElementById("critical-count").textContent = counts.CRITICAL;

    document.getElementById("high-count").textContent = counts.HIGH;

    document.getElementById("medium-count").textContent = counts.MEDIUM;

    document.getElementById("low-count").textContent = counts.LOW;
}

function displayIncidents() {

    container.replaceChildren();

    if (data.incidents.length === 0) {

        container.appendChild(
            createElement(
                "p",
                "incident-card",
                "No security incidents detected."
            )
        );

        return;
    }

    data.incidents.forEach(incident => {

        const card = createElement("div", "incident-card");

        // Incident heading
        const header = createElement("div", "incident-header");

        header.appendChild(
            createElement("h2", "", incident.id)
        );

        header.appendChild(
            createElement(
                "span",
                "severity " + incident.severity,
                incident.severity
            )
        );

        card.appendChild(header);

        // Incident information
        const info = createElement("div", "incident-info");

        addInfo(info, "Account", incident.account);

        addInfo(info, "Risk Score", incident.score + "/100");

        addInfo(info, "First Seen", incident.first_seen);

        addInfo(info, "Last Seen", incident.last_seen);

        addInfo(info, "Related Alerts", incident.alerts.length);

        card.appendChild(info);

        // Detected activities
        card.appendChild(
            createElement("h3", "", "Detected Activities")
        );

        const alertList = createElement("ul");

        incident.alerts.forEach(alert => {

            const item = createElement("li");

            item.appendChild(
                createElement(
                    "strong",
                    "",
                    alert.time + " - " + alert.description
                )
            );

            item.appendChild(
                document.createTextNode(
                    " [" + alert.severity + "]"
                )
            );

            const details = createElement("ul");

            [
                ["Account", alert.account],
                ["Source IP", alert.ip],
                ["MITRE Tactic", alert.mitre_tactic],
                ["MITRE Technique", alert.mitre_technique],
                ["Technique ID", alert.mitre_technique_id],
                ["Sub-technique", alert.mitre_sub_technique],
                ["Sub-technique ID", alert.mitre_sub_technique_id]
            ].forEach(([label, value]) => {

                details.appendChild(
                    createElement(
                        "li",
                        "",
                        label + ": " + (value || "Not available")
                    )
                );
            });

            item.appendChild(details);
            alertList.appendChild(item);
        });

        card.appendChild(alertList);

        // Recommendations
        card.appendChild(
            createElement("h3", "", "Investigation Recommendations")
        );

        const recommendations = [];

        if (incident.severity === "CRITICAL") {

            recommendations.push(
                "Immediately investigate the incident.",
                "Review affected account activity.",
                "Consider isolating affected systems."
            );

        } else if (incident.severity === "HIGH") {

            recommendations.push(
                "Investigate suspicious authentication activity.",
                "Review account and privilege changes.",
                "Verify whether the activity was authorized."
            );

        } else if (incident.severity === "MEDIUM") {

            recommendations.push(
                "Review the detected security activity.",
                "Monitor the affected account."
            );

        } else {

            recommendations.push(
                "Continue monitoring the affected account."
            );
        }

        const recommendationList = createElement("ul");

        recommendations.forEach(recommendation => {

            recommendationList.appendChild(
                createElement("li", "", recommendation)
            );
        });

        card.appendChild(recommendationList);

        container.appendChild(card);
    });
}

if(data){
    displaySummary()
    displayIncidents()
}