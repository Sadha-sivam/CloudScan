from .base import BaseCollector
from .mock import MockCollector, builtin_dataset_names

__all__ = ["AWSCollector", "BaseCollector", "MockCollector", "builtin_dataset_names"]


def __getattr__(name: str):
    if name == "AWSCollector":  # imported lazily so mock mode never needs boto3 credentials/config
        from .aws import AWSCollector

        return AWSCollector
    raise AttributeError(name)
