"""Tests for src.detection.sequence."""

from __future__ import annotations

import numpy as np
import pytest

from src.detection.sequence import WINDOW_SIZE, SlidingWindowBuffer, build_sequences


N_FEATURES = 41  # NSL-KDD feature count


# --------------------------------------------------------------------------- #
# build_sequences                                                              #
# --------------------------------------------------------------------------- #

class TestBuildSequences:
    def test_exact_window_size(self) -> None:
        """20 events → exactly 1 window."""
        features = np.random.randn(20, N_FEATURES).astype(np.float32)
        labels = np.array([0] * 19 + [1], dtype=np.int32)
        X, y = build_sequences(features, labels, window_size=20)
        assert X.shape == (1, 20, N_FEATURES)
        assert y.shape == (1,)
        assert y[0] == 1  # last-event label

    def test_21_events_gives_2_windows(self) -> None:
        features = np.random.randn(21, N_FEATURES).astype(np.float32)
        labels = np.array([0] * 20 + [1], dtype=np.int32)
        X, y = build_sequences(features, labels, window_size=20)
        assert X.shape == (2, 20, N_FEATURES)
        assert y[0] == 0  # last of first window is event 19 (label 0)
        assert y[1] == 1  # last of second window is event 20 (label 1)

    def test_fewer_than_window_size_raises(self) -> None:
        features = np.random.randn(19, N_FEATURES).astype(np.float32)
        labels = np.zeros(19, dtype=np.int32)
        with pytest.raises(ValueError, match="at least 20 samples"):
            build_sequences(features, labels, window_size=20)

    def test_many_events(self) -> None:
        n = 100
        features = np.random.randn(n, N_FEATURES).astype(np.float32)
        labels = np.zeros(n, dtype=np.int32)
        X, y = build_sequences(features, labels, window_size=20)
        expected_windows = n - 20 + 1  # 81
        assert X.shape == (expected_windows, 20, N_FEATURES)
        assert y.shape == (expected_windows,)

    def test_last_event_labelling(self) -> None:
        """Verify the label comes from the final event in each window."""
        features = np.random.randn(25, N_FEATURES).astype(np.float32)
        labels = np.zeros(25, dtype=np.int32)
        labels[19] = 1  # event index 19
        labels[22] = 1  # event index 22

        X, y = build_sequences(features, labels, window_size=20)
        # window 0: events 0..19  → label = labels[19] = 1
        assert y[0] == 1
        # window 1: events 1..20  → label = labels[20] = 0
        assert y[1] == 0
        # window 3: events 3..22  → label = labels[22] = 1
        assert y[3] == 1

    def test_window_content_is_correct_slice(self) -> None:
        features = np.arange(100 * N_FEATURES, dtype=np.float32).reshape(100, N_FEATURES)
        labels = np.zeros(100, dtype=np.int32)
        X, y = build_sequences(features, labels, window_size=20)
        # Window 5 should be rows 5..24
        np.testing.assert_array_equal(X[5], features[5:25])

    def test_custom_window_size(self) -> None:
        features = np.random.randn(10, 5).astype(np.float32)
        labels = np.zeros(10, dtype=np.int32)
        X, y = build_sequences(features, labels, window_size=5)
        assert X.shape == (6, 5, 5)


# --------------------------------------------------------------------------- #
# SlidingWindowBuffer                                                          #
# --------------------------------------------------------------------------- #

class TestSlidingWindowBuffer:
    def test_not_ready_initially(self) -> None:
        buf = SlidingWindowBuffer(window_size=20, n_features=N_FEATURES)
        assert not buf.is_ready
        assert buf.count == 0

    def test_returns_none_until_full(self) -> None:
        buf = SlidingWindowBuffer(window_size=20, n_features=N_FEATURES)
        for i in range(19):
            result = buf.add_event(np.zeros(N_FEATURES, dtype=np.float32))
            assert result is None
        assert buf.count == 19
        assert not buf.is_ready

    def test_returns_window_when_full(self) -> None:
        buf = SlidingWindowBuffer(window_size=20, n_features=N_FEATURES)
        for i in range(20):
            result = buf.add_event(np.full(N_FEATURES, float(i), dtype=np.float32))
        assert result is not None
        assert result.shape == (20, N_FEATURES)
        assert buf.is_ready

    def test_sliding_after_full(self) -> None:
        """After 20 events, the 21st should also return a window (slid by 1)."""
        buf = SlidingWindowBuffer(window_size=20, n_features=N_FEATURES)
        for i in range(20):
            buf.add_event(np.full(N_FEATURES, float(i), dtype=np.float32))
        # 21st event
        result = buf.add_event(np.full(N_FEATURES, 20.0, dtype=np.float32))
        assert result is not None
        assert result.shape == (20, N_FEATURES)
        # First row should now be event 1 (slid forward), not event 0
        assert result[0, 0] == pytest.approx(1.0)
        # Last row should be event 20
        assert result[-1, 0] == pytest.approx(20.0)

    def test_wrong_shape_raises(self) -> None:
        buf = SlidingWindowBuffer(window_size=20, n_features=N_FEATURES)
        with pytest.raises(ValueError, match="Expected shape"):
            buf.add_event(np.zeros(10, dtype=np.float32))

    def test_2d_input_raises(self) -> None:
        buf = SlidingWindowBuffer(window_size=20, n_features=N_FEATURES)
        with pytest.raises(ValueError, match="Expected shape"):
            buf.add_event(np.zeros((1, N_FEATURES), dtype=np.float32))

    def test_reset_clears_buffer(self) -> None:
        buf = SlidingWindowBuffer(window_size=20, n_features=N_FEATURES)
        for _ in range(20):
            buf.add_event(np.zeros(N_FEATURES, dtype=np.float32))
        assert buf.is_ready
        buf.reset()
        assert not buf.is_ready
        assert buf.count == 0

    def test_get_window_when_not_ready(self) -> None:
        buf = SlidingWindowBuffer(window_size=5, n_features=3)
        assert buf.get_window() is None

    def test_get_window_when_ready(self) -> None:
        buf = SlidingWindowBuffer(window_size=3, n_features=2)
        for i in range(3):
            buf.add_event(np.array([float(i), float(i + 1)], dtype=np.float32))
        window = buf.get_window()
        assert window is not None
        assert window.shape == (3, 2)

    def test_does_not_modify_input_array(self) -> None:
        buf = SlidingWindowBuffer(window_size=3, n_features=2)
        vec = np.array([1.0, 2.0], dtype=np.float32)
        buf.add_event(vec)
        vec[0] = 999.0  # mutate original
        # Buffer should have the original value, not the mutated one
        assert buf._buffer[0][0] == pytest.approx(1.0)
