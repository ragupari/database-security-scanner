class EncryptedCheckStrategy:
    def isEncrypted(self, data) -> bool:
        raise NotImplementedError


class RegexCheck(EncryptedCheckStrategy):
    def isEncrypted(self, data) -> bool:
        pass


class AICheck(EncryptedCheckStrategy):
    def isEncrypted(self, data) -> bool:
        pass