"""Sliding-window sequence construction.

Provides two interfaces:

``build_sequences``
    Batch construction for training: converts a (n_samples, n_features)
    array + labels into (n_windows, window_size, n_features) windows with
    last-event labelling.

``SlidingWindowBuffer``
    Runtime buffer for live inference: accumulates individual feature
    vectors and emits a complete window when ``WINDOW_SIZE`` events have
    been collected.

Window behaviour
~~~~~~~~~~~~~~~~
::

    E1  E2  E3  ...  E20   → Window 1   (label = label of E20)
    E2  E3  E4  ...  E21   → Window 2   (label = label of E21)
    E3  E4  E5  ...  E22   → Window 3   (label = label of E22)
    ...

WINDOW_SIZE = 20 by default (configurable).
"""

from __future__ import annotations

import logging
from collections import deque

import numpy as np

logger = logging.getLogger(__name__)

WINDOW_SIZE: int = 20
"""Default sliding-window length (number of events per sequence)."""


# --------------------------------------------------------------------------- #
# Batch construction (training)                                                #
# --------------------------------------------------------------------------- #


def build_sequences(
    features: np.ndarray,
    labels: np.ndarray,
    window_size: int = WINDOW_SIZE,
) -> tuple[np.ndarray, np.ndarray]:
    """Build sliding-window sequences with last-event labelling.

    Parameters
    ----------
    features : np.ndarray
        Shape ``(n_samples, n_features)`` — one row per event.
    labels : np.ndarray
        Shape ``(n_samples,)`` — binary label per event (0 or 1).
    window_size : int
        Number of events per window.

    Returns
    -------
    X : np.ndarray
        Shape ``(n_windows, window_size, n_features)``.
    y : np.ndarray
        Shape ``(n_windows,)`` — label of the **last** event in each window.

    Raises
    ------
    ValueError
        If ``features`` has fewer rows than ``window_size``.
    """
    n_samples, n_features = features.shape

    if n_samples < window_size:
        raise ValueError(
            f"Need at least {window_size} samples to build a window, "
            f"got {n_samples}."
        )

    n_windows = n_samples - window_size + 1
    X = np.empty((n_windows, window_size, n_features), dtype=features.dtype)
    y = np.empty(n_windows, dtype=labels.dtype)

    for i in range(n_windows):
        X[i] = features[i : i + window_size]
        y[i] = labels[i + window_size - 1]  # last-event label

    return X, y


# --------------------------------------------------------------------------- #
# Runtime buffer (inference)                                                   #
# --------------------------------------------------------------------------- #


class SlidingWindowBuffer:
    """Accumulates feature vectors and emits complete windows.

    Usage::

        buf = SlidingWindowBuffer(window_size=20, n_features=41)
        for event in stream:
            vec = preprocess_event(event, encoders, scaler)
            window = buf.add_event(vec)
            if window is not None:
                classification = detector.predict_sequence(window)

    The buffer uses a fixed-length deque.  After the first ``window_size``
    events have arrived, every subsequent ``add_event`` call returns a
    complete window (the most recent ``window_size`` vectors).

    Parameters
    ----------
    window_size : int
        Number of events per window.
    n_features : int
        Expected dimensionality of each feature vector.
    """

    def __init__(self, window_size: int = WINDOW_SIZE, n_features: int = 41) -> None:
        self.window_size = window_size
        self.n_features = n_features
        self._buffer: deque[np.ndarray] = deque(maxlen=window_size)

    # -- public interface ---------------------------------------------------

    @property
    def is_ready(self) -> bool:
        """True when the buffer contains a full window."""
        return len(self._buffer) == self.window_size

    @property
    def count(self) -> int:
        """Number of events currently in the buffer."""
        return len(self._buffer)

    def add_event(self, feature_vector: np.ndarray) -> np.ndarray | None:
        """Push one feature vector.  Returns a ``(window_size, n_features)``
        array if the buffer is full after the push, otherwise ``None``.

        Parameters
        ----------
        feature_vector : np.ndarray
            Shape ``(n_features,)``.

        Returns
        -------
        np.ndarray or None
            The current window if ready, else ``None``.

        Raises
        ------
        ValueError
            If ``feature_vector`` has the wrong shape.
        """
        if feature_vector.ndim != 1 or feature_vector.shape[0] != self.n_features:
            raise ValueError(
                f"Expected shape ({self.n_features},), "
                f"got {feature_vector.shape}"
            )

        self._buffer.append(feature_vector.copy())

        if self.is_ready:
            return np.array(self._buffer, dtype=np.float32)
        return None

    def reset(self) -> None:
        """Clear the buffer."""
        self._buffer.clear()

    def get_window(self) -> np.ndarray | None:
        """Return the current window without adding a new event, or
        ``None`` if not yet full."""
        if not self.is_ready:
            return None
        return np.array(self._buffer, dtype=np.float32)
