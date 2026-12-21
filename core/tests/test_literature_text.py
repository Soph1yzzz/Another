import sys
from pathlib import Path
import pytest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
from math_hub.literature_text import normalize, PlainText

def test_source_allowlist():
    assert normalize("https://arxiv.org/abs/2301.00001v2")=="https://arxiv.org/pdf/2301.00001v2"
    assert normalize("https://www.erdosproblems.com/963#comments")=="https://www.erdosproblems.com/963"
    for url in ["http://arxiv.org/pdf/1","https://127.0.0.1/963","https://arxiv.org.evil.com/pdf/1","https://arxiv.org:8080/pdf/1","https://arxiv.org@localhost/pdf/1","https://arxiv.org/pdf/../secret","https://arxiv.org/pdf/1?foo=bar"]:
        with pytest.raises(ValueError): normalize(url)

def test_html_text_ignores_script():
    p=PlainText()
    p.feed("<h1>Title</h1><script>untrusted JS</script><p>Math &amp; logic</p>")
    assert "Math & logic" in "".join(p.parts)
    assert "untrusted JS" not in "".join(p.parts)
