"""Exception hierarchy. Everything raised on purpose derives from CloudScanError."""


class CloudScanError(Exception):
    """Base class for all expected CloudScan errors."""


class ConfigurationError(CloudScanError):
    """Invalid configuration or user input."""


class CollectionError(CloudScanError):
    """A collector could not obtain configuration data."""


class DatasetError(CollectionError):
    """A mock dataset is missing or malformed."""


class RuleError(CloudScanError):
    """A rule definition or rule check is invalid."""


class StorageError(CloudScanError):
    """The scan database could not be read or written."""


class WriteOperationBlocked(CloudScanError):
    """A cloud API call that is not on the read-only allow-list was attempted."""
