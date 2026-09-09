from src.models.conflict import ConflictRecord, ConflictStatus
from src.models.threat_classification import ModelFamily
from src.models.triage_result import TriageVerdict
from src.reasoning.conflict_store import ConflictStore


def make_record(record_id: str = "c-1", alert_id: str = "a-1", **overrides) -> ConflictRecord:
    defaults = dict(
        id=record_id,
        alert_id=alert_id,
        status=ConflictStatus.CONFLICT,
        llm_verdict=TriageVerdict.BENIGN,
        llm_confidence=0.7,
        llm_says_malicious=False,
        ml_model_family=ModelFamily.CNN_CICIDS2017,
        ml_predicted_class="attack",
        ml_confidence=0.9,
        ml_says_malicious=True,
        triage_prompt="full prompt",
        triage_response="full response",
    )
    defaults.update(overrides)
    return ConflictRecord(**defaults)


def test_save_and_get_roundtrip(tmp_path):
    store = ConflictStore(dsn=f"sqlite:///{tmp_path / 'conflicts.db'}")
    record = make_record()
    store.save(record)

    fetched = store.get("c-1")
    assert fetched is not None
    assert fetched.alert_id == "a-1"
    assert fetched.status == ConflictStatus.CONFLICT
    assert fetched.triage_prompt == "full prompt"
    assert fetched.triage_response == "full response"


def test_get_missing_returns_none(tmp_path):
    store = ConflictStore(dsn=f"sqlite:///{tmp_path / 'conflicts.db'}")
    assert store.get("does-not-exist") is None


def test_list_for_alert_filters_and_orders(tmp_path):
    store = ConflictStore(dsn=f"sqlite:///{tmp_path / 'conflicts.db'}")
    store.save(make_record("c-1", "a-1"))
    store.save(make_record("c-2", "a-1"))
    store.save(make_record("c-3", "a-2"))

    results = store.list_for_alert("a-1")
    assert {r.id for r in results} == {"c-1", "c-2"}


def test_count(tmp_path):
    store = ConflictStore(dsn=f"sqlite:///{tmp_path / 'conflicts.db'}")
    assert store.count() == 0
    store.save(make_record("c-1"))
    store.save(make_record("c-2", alert_id="a-2"))
    assert store.count() == 2
