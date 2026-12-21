from math_hub import observe


def test_terminal_reserve_is_bounded_and_drained(tmp_path, monkeypatch):
    sink = observe.Sink(tmp_path)
    seen = []
    monkeypatch.setattr(sink, "_append", lambda stream, row, tick: seen.append(stream))
    for _ in range(512):
        sink.submit("trace", {})
    for i in range(33):
        sink.submit("dispatch", {"stage": "dispatch_returned" if i % 2 else "dispatch_raised"})
    assert sink.loss == 1
    sink.stop.set()
    sink._run()
    assert seen == ["dispatch"] * 32 + ["trace"] * 512
    assert sink.errors == 0
