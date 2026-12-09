
const scanButton = document.getElementById("scanButton");
const logInput = document.getElementById("logInput");
const sanitizedOutput = document.getElementById("sanitizedOutput");

scanButton.addEventListener("click", function () {

    let text = logInput.value;

    if (text.trim() === "") {
        sanitizedOutput.textContent = "Please enter some logs first.";
        return;
    }

    const patterns = [
        {
            name: "EMAIL",
            regex: /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi
        },
        {
            name: "PHONE",
            regex: /\b\d{10}\b/g
        },
        {
            name: "TOKEN",
            regex: /\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi
        },
        {
            name: "DATABASE",
            regex: /\b(?:mysql|postgres|postgresql):\/\/[^\s]+/gi
        }
    ];

    const replacements = new Map();
    const counts = {
        EMAIL: 0,
        PHONE: 0,
        TOKEN: 0,
        DATABASE: 0
    };

    patterns.forEach(function (pattern) {

        text = text.replace(pattern.regex, function (match) {

            if (!replacements.has(pattern.name + match)) {
                counts[pattern.name]++;
                const placeholder =
                    `[${pattern.name}_${counts[pattern.name]}]`;

                replacements.set(pattern.name + match, placeholder);
            }

            return replacements.get(pattern.name + match);
        });

    });

    sanitizedOutput.textContent =
        "SANITIZED LOG:\n\n" + text +
        "\n\nREDACTION SUMMARY:\n" +
        "Emails: " + counts.EMAIL + "\n" +
        "Phone numbers: " + counts.PHONE + "\n" +
        "Tokens: " + counts.TOKEN + "\n" +
        "Database credentials: " + counts.DATABASE;
});
