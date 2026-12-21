#!/usr/bin/env python3

import sys
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import train_test_split

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import config


# ============================================================
# PROJECT CONFIGURATION
# ============================================================

FEATURES = config.ML_FEATURES


# ============================================================
# SYNTHETIC TRAINING DATA
# ============================================================
#
# The values represent features calculated over the same
# 10-second monitoring window used by realtime_monitor.py.
#
# Label:
#   0 = NORMAL
#   1 = ATTACK
#
# Attack categories represented:
#   - Port scanning
#   - SYN-heavy activity
#   - Repeated login attempts
#   - High-rate TCP activity
#   - Mixed suspicious traffic
#
# This dataset is synthetic and intended for controlled
# project demonstration/testing.
# ============================================================

data = {

    "packet_rate": [
        # NORMAL
        0.5, 1.0, 1.5, 2.0,
        2.5, 3.0, 3.5, 4.0,
        4.5, 5.0, 6.0, 7.0,
        8.0, 9.0, 10.0, 12.0,
        1.5, 2.5, 3.5, 5.5,
        7.5, 9.5, 11.0, 13.0,

        # ATTACK
        2.5, 3.5, 4.5, 5.5,
        6.5, 7.5, 8.5, 10.0,
        12.0, 15.0, 18.0, 22.0,
        25.0, 30.0, 35.0, 40.0,
        50.0, 60.0, 75.0, 90.0,
        20.0, 28.0, 36.0, 45.0,
    ],

    "unique_dst_ports": [
        # NORMAL
        1, 1, 1, 1,
        1, 1, 1, 1,
        1, 1, 1, 2,
        2, 2, 2, 2,
        1, 1, 2, 2,
        2, 2, 3, 3,

        # ATTACK
        2, 3, 4, 5,
        6, 7, 8, 10,
        12, 15, 18, 20,
        22, 25, 28, 30,
        15, 20, 25, 30,
        8, 12, 18, 24,
    ],

    "syn_count": [
        # NORMAL
        0, 0, 1, 1,
        1, 1, 1, 2,
        2, 2, 2, 2,
        3, 3, 3, 3,
        0, 1, 1, 2,
        2, 3, 3, 4,

        # ATTACK
        5, 8, 10, 12,
        15, 18, 20, 25,
        30, 35, 40, 45,
        50, 60, 70, 80,
        40, 55, 65, 75,
        25, 35, 50, 65,
    ],

    "tcp_count": [
        # NORMAL
        1, 2, 3, 4,
        5, 6, 7, 8,
        9, 10, 11, 12,
        13, 14, 15, 16,
        2, 4, 6, 8,
        10, 12, 15, 18,

        # ATTACK
        8, 10, 12, 15,
        18, 20, 22, 28,
        32, 38, 45, 52,
        60, 70, 80, 90,
        45, 55, 70, 85,
        30, 42, 58, 75,
    ],

    "byte_count": [
        # NORMAL
        80, 150, 220, 300,
        380, 460, 550, 650,
        750, 850, 1000, 1150,
        1300, 1450, 1600, 1800,
        180, 350, 500, 700,
        900, 1100, 1400, 1700,

        # ATTACK
        900, 1100, 1300, 1600,
        1900, 2200, 2500, 3000,
        3500, 4200, 5000, 6000,
        7000, 8500, 10000, 12000,
        6500, 8000, 10500, 13000,
        4000, 5500, 7500, 10000,
    ],

    "login_attempts": [
        # NORMAL
        0, 0, 0, 0,
        0, 0, 0, 0,
        0, 0, 0, 1,
        1, 1, 1, 1,
        0, 0, 1, 1,
        1, 1, 1, 2,

        # ATTACK
        1, 2, 3, 4,
        5, 6, 7, 8,
        9, 10, 12, 14,
        16, 18, 20, 25,
        10, 14, 18, 22,
        6, 10, 15, 20,
    ],

    "label": [
        # NORMAL
        0, 0, 0, 0,
        0, 0, 0, 0,
        0, 0, 0, 0,
        0, 0, 0, 0,
        0, 0, 0, 0,
        0, 0, 0, 0,

        # ATTACK
        1, 1, 1, 1,
        1, 1, 1, 1,
        1, 1, 1, 1,
        1, 1, 1, 1,
        1, 1, 1, 1,
        1, 1, 1, 1,
    ],
}


# ============================================================
# BUILD DATASET
# ============================================================

df = pd.DataFrame(data)

X = df[FEATURES]
y = df["label"]


# ============================================================
# TRAIN / TEST SPLIT
# ============================================================

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.25,
    random_state=42,
    stratify=y
)


# ============================================================
# RANDOM FOREST MODEL
# ============================================================

model = RandomForestClassifier(
    n_estimators=250,
    class_weight="balanced",
    random_state=42
)

model.fit(X_train, y_train)


# ============================================================
# EVALUATION
# ============================================================

predictions = model.predict(X_test)

accuracy = accuracy_score(
    y_test,
    predictions
)


# ============================================================
# OUTPUT
# ============================================================

print("=" * 55)
print("       DeceptNet-SDN ML Model Training")
print("=" * 55)
print()

print("Features:")

for feature in FEATURES:
    print(f"  - {feature}")

print()

print(f"Total samples    : {len(df)}")
print(f"Training samples : {len(X_train)}")
print(f"Testing samples  : {len(X_test)}")
print(f"Normal samples   : {(y == 0).sum()}")
print(f"Attack samples   : {(y == 1).sum()}")
print(f"Model accuracy   : {accuracy:.2f}")

print()

print("Classification report:")

print(
    classification_report(
        y_test,
        predictions,
        zero_division=0
    )
)


# ============================================================
# SAVE MODEL
# ============================================================

config.initialize_directories()

joblib.dump(
    model,
    config.MODEL_FILE
)

print()

print(f"Model saved to: {config.MODEL_FILE}")

print()

print("NOTE: Training data is synthetic and is intended")
print("for controlled project demonstration/testing.")
print("The reported accuracy applies only to this synthetic")
print("held-out test set and must not be interpreted as")
print("real-world attack-detection accuracy.")

print("=" * 55)
