# The README demo: the quickstart, run on the bundled examples/. Recorded with
# https://github.com/charmbracelet/vhs in an image that adds a linux keyspan to
# ghcr.io/charmbracelet/vhs, with examples/ mounted at /examples:
#   docker run --rm -v "$PWD":/vhs -v "$PWD/../examples":/examples:ro <image> demo.tape
Output demo.gif
Set Shell "bash"
Set FontSize 16
Set Width 1300
Set Height 440
Set Theme "GitHub Dark"
Set TypingSpeed 35ms
Set Padding 20
Hide
Type `export PS1='$ ' && rm -rf /tmp/demo && mkdir -p /tmp/demo && cp -r /examples /tmp/demo/examples && cd /tmp/demo && clear` Enter
Sleep 1s
Show
Type "keyspan ingest gitleaks examples/reports/gitleaks.json" Sleep 300ms Enter
Sleep 1500ms
Type "keyspan scan examples/repo" Sleep 300ms Enter
Sleep 1500ms
Type "keyspan recorrelate" Sleep 300ms Enter
Sleep 1500ms
Type "keyspan blast-radius name:DATABASE_PASSWORD" Sleep 400ms Enter
Sleep 8s
