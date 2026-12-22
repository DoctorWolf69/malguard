# Renders docs/demo.gif with VHS (https://github.com/charmbracelet/vhs).
# Run the "demo-gif" workflow in GitHub Actions, or locally with vhs and Python installed:
#   vhs docs/demo.tape
Output docs/demo.gif
Set Shell bash
Set FontSize 18
Set Width 1100
Set Height 560
Set TypingSpeed 40ms

Hide
Type "pip install -q . 2>/dev/null && mkdir -p /tmp/demo && cd /tmp/demo && clear"
Enter
Sleep 8s
Type `printf '%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$' 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > eicar.com`
Enter
Type "echo hello > notes.txt && echo x > invoice.pdf.exe && clear"
Enter
Show

Type "ls"
Enter
Sleep 1s
Type "mal-guard --path . --heuristics --quarantine --report"
Enter
Sleep 3s
Type "echo exit code: $?"
Enter
Sleep 1s
Type "ls"
Enter
Sleep 4s
