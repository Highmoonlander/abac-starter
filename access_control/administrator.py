from typing import Literal, Optional

from access_control.models import Condition, Policy, Rule
from access_control.policy_enforcement import Policy_Decision_Point, Policy_Enforcement_Point
from models import Collection, ObjectModel, SubjectModel, User


class AccessControlAdministrator:
    """Service and seeding layer for ABAC policies, subjects, and objects."""

    def __init__(self) -> None:
        self._policies: dict[str, Policy] = {}
        self._users: dict[str, User] = {}
        self._collections: dict[str, Collection] = {}

    # --- Condition / rule helpers ---

    @staticmethod
    def build_condition(
        subject_template: SubjectModel,
        curr_attribute: str,
        operation: str,
        wanted_value: str,
    ) -> Condition:
        return Condition(
            curr_subject=subject_template,
            curr_attribute=curr_attribute,
            operation=operation,
            wanted_value=wanted_value,
        )

    @staticmethod
    def build_rule(
        domain_name: str,
        policy_id: str,
        action: list[str],
        conditions: list[Condition],
        access: bool = True,
    ) -> Rule:
        return Rule(
            domain_name=domain_name,
            policy_id=policy_id,
            action=action,
            conditions=conditions,
            access=access,
        )

    # --- Policy service ---

    def create_policy(
        self,
        domain_name: str,
        policy_name: str,
        policy_type: Literal["ALL", "ANY"],
        rules: Optional[list[Rule]] = None,
    ) -> Policy:
        policy = Policy(
            domain_name=domain_name,
            policy_name=policy_name,
            policy_type=policy_type,
            rules=rules or [],
        )
        self._policies[policy.id] = policy
        return policy

    def get_policy(self, policy_id: str) -> Optional[Policy]:
        return self._policies.get(policy_id)

    def list_policies(self, domain_name: Optional[str] = None) -> list[Policy]:
        policies = list(self._policies.values())
        if domain_name is not None:
            policies = [p for p in policies if p.domain_name == domain_name]
        return policies

    def delete_policy(self, policy_id: str) -> bool:
        if policy_id not in self._policies:
            return False
        del self._policies[policy_id]
        for collection in self._collections.values():
            collection.policies = [p for p in collection.policies if p.id != policy_id]
        return True

    def add_rule(self, policy_id: str, rule: Rule) -> Policy:
        policy = self._require_policy(policy_id)
        rule.policy_id = policy.id
        rule.domain_name = policy.domain_name
        policy.rules.append(rule)
        self._policies[policy.id] = policy
        return policy

    # --- User service ---

    def create_user(
        self,
        first_name: str,
        last_name: str,
        email: str,
        clearance: str,
        role: Literal["platform_admin", "domain_admin", "manager", "user"] = "user",
        accessible_domains: Optional[list[str]] = None,
    ) -> User:
        user = User(
            first_name=first_name,
            last_name=last_name,
            email=email,
            clearance=clearance,
            role=role,
            accessible_domains=accessible_domains or [],
        )
        self._users[user.id] = user
        return user

    def get_user(self, user_id: str) -> Optional[User]:
        return self._users.get(user_id)

    def list_users(self) -> list[User]:
        return list(self._users.values())

    def delete_user(self, user_id: str) -> bool:
        return self._users.pop(user_id, None) is not None

    # --- Collection service ---

    def create_collection(
        self,
        domain_name: str,
        collection_name: str,
        clearance: str,
        uploaded_by: User,
        policy_ids: Optional[list[str]] = None,
    ) -> Collection:
        policies = [
            self._require_policy(policy_id) for policy_id in (policy_ids or [])
        ]
        collection = Collection(
            domain_name=domain_name,
            collection_name=collection_name,
            clearance=clearance,
            uploaded_by=uploaded_by,
            policies=policies,
        )
        self._collections[collection.id] = collection
        return collection

    def get_collection(self, collection_id: str) -> Optional[Collection]:
        return self._collections.get(collection_id)

    def list_collections(self, domain_name: Optional[str] = None) -> list[Collection]:
        collections = list(self._collections.values())
        if domain_name is not None:
            collections = [c for c in collections if c.domain_name == domain_name]
        return collections

    def delete_collection(self, collection_id: str) -> bool:
        return self._collections.pop(collection_id, None) is not None

    def attach_policy(self, collection_id: str, policy_id: str) -> Collection:
        collection = self._require_collection(collection_id)
        policy = self._require_policy(policy_id)
        if not any(p.id == policy.id for p in collection.policies):
            collection.policies.append(policy)
        self._collections[collection.id] = collection
        return collection

    def detach_policy(self, collection_id: str, policy_id: str) -> Collection:
        collection = self._require_collection(collection_id)
        collection.policies = [p for p in collection.policies if p.id != policy_id]
        self._collections[collection.id] = collection
        return collection

    # --- Access service ---

    @staticmethod
    def is_action_allowed(
        requested_action: str,
        requesting_subject: SubjectModel,
        requested_object: ObjectModel,
    ) -> bool:
        return Policy_Decision_Point.evaluate(
            requested_action, requesting_subject, requested_object
        )

    @staticmethod
    def get_allowed_actions(
        requesting_subject: SubjectModel,
        requested_object: ObjectModel,
    ) -> list[str]:
        allowed_actions: set[str] = set()

        for policy in requested_object.policies:
            enforce, actions = Policy_Enforcement_Point.enforce(
                requesting_subject, policy
            )
            if not enforce:
                return []
            allowed_actions.update(actions)

        return sorted(allowed_actions)

    # --- Seeding ---

    def seed(self) -> dict[str, object]:
        users = self.seed_users()
        policies = self.seed_policies(users)
        collections = self.seed_collections(users, policies)
        return {"users": users, "policies": policies, "collections": collections}

    def seed_policies(self, users: dict[str, User]) -> dict[str, Policy]:
        subject_template = users["user"]

        read_rule = self.build_rule(
            domain_name="finance",
            policy_id="",
            action=["read"],
            conditions=[
                self.build_condition(
                    subject_template, "role", "GREATER_THAN_EQUAL_TO", "user"
                ),
                self.build_condition(
                    subject_template, "clearance", "GREATER_THAN_EQUAL_TO", "RESTRICTED"
                ),
            ],
        )

        write_rule = self.build_rule(
            domain_name="finance",
            policy_id="",
            action=["write", "update"],
            conditions=[
                self.build_condition(
                    subject_template, "role", "GREATER_THAN_EQUAL_TO", "manager"
                ),
                self.build_condition(
                    subject_template,
                    "clearance",
                    "GREATER_THAN_EQUAL_TO",
                    "CONFIDENTIAL",
                ),
            ],
        )

        finance_access = self.create_policy(
            domain_name="finance",
            policy_name="finance_collection_access",
            policy_type="ANY",
            rules=[],
        )
        self.add_rule(finance_access.id, read_rule)
        self.add_rule(finance_access.id, write_rule)

        admin_rule = self.build_rule(
            domain_name="finance",
            policy_id="",
            action=["read", "write", "update", "delete"],
            conditions=[
                self.build_condition(
                    users["platform_admin"], "role", "EQUAL_TO", "platform_admin"
                ),
            ],
        )

        platform_override = self.create_policy(
            domain_name="finance",
            policy_name="platform_admin_override",
            policy_type="ANY",
            rules=[admin_rule],
        )

        policies = {
            "finance_access": finance_access,
            "platform_override": platform_override,
        }
        return policies

    def clear(self) -> None:
        self._policies.clear()
        self._users.clear()
        self._collections.clear()

    def _require_policy(self, policy_id: str) -> Policy:
        policy = self.get_policy(policy_id)
        if policy is None:
            raise ValueError(f"Policy not found: {policy_id}")
        return policy

    def _require_collection(self, collection_id: str) -> Collection:
        collection = self.get_collection(collection_id)
        if collection is None:
            raise ValueError(f"Collection not found: {collection_id}")
        return collection
