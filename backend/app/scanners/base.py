from abc import ABC, abstractmethod
from typing import Dict, List


class ScannerAdapter(ABC):
    name: str
    capabilities: List[str] = []

    def __init__(self, settings):
        self.settings = settings

    @abstractmethod
    def is_available(self) -> bool:
        raise NotImplementedError

    @abstractmethod
    def scan(self, target_url: str) -> List[Dict]:
        raise NotImplementedError


class ScannerRegistry:
    def __init__(self):
        self._scanners: Dict[str, ScannerAdapter] = {}

    def register(self, scanner: ScannerAdapter):
        self._scanners[scanner.name] = scanner

    def get_enabled(self, enabled_names: List[str]) -> List[ScannerAdapter]:
        return [s for n, s in self._scanners.items() if n in enabled_names and s.is_available()]


registry = ScannerRegistry()