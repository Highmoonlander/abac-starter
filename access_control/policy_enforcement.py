from typing import Optional

from access_control.models import *
from models import *

ROLE_SCALE = {"platform_admin": 5, "domain_admin": 4, "manager": 3, "user": 2}

CLEARANCE_SCALE = {
    "PUBLIC": 0,
    "RESTRICTED": 1,
    "CONFIDENTIAL": 2,
    "SUPER_CONFIDENTIAL": 3,
}


def is_equal(x, y, invert: bool = False) -> bool:
    if invert:
        return x != y
    return x == y


def is_greater_than(
    x, y, attribute: Optional[str] = None, invert: bool = False
) -> bool:
    if attribute == "ROLE":
        scale = ROLE_SCALE
        normalize = str.lower
    elif attribute == "CLEARANCE":
        scale = CLEARANCE_SCALE
        normalize = str.upper
    else:
        raise ValueError(f"Unknown attribute type: {attribute}")

    x_value = scale.get(normalize(str(x)))
    y_value = scale.get(normalize(str(y)))

    if x_value is None or y_value is None:
        raise ValueError(f"Invalid value for {attribute}: {x} or {y}")

    if invert:
        return x_value < y_value
    return x_value > y_value


def starts_with(x: str, y: str, invert: bool = False) -> bool:
    if invert:
        return x.endswith(y)
    return x.startswith(y)


def contains_string(x: str, y: str, invert: bool = False) -> bool:
    is_present = y in x
    return is_present if not invert else not is_present


class Policy_Enforcement_Point:
    def __init__(self) -> None:
        pass

    @staticmethod
    def evaluate_condition(
        requesting_subject: SubjectModel, condition: Condition
    ) -> bool:
        subject_json = requesting_subject.model_dump(mode="json")
        subject_attribute_value = subject_json.get(condition.curr_attribute, None)
        wanted_value = condition.wanted_value.upper()

        if subject_attribute_value is None:
            return False

        subject_attribute_value = str(subject_attribute_value).upper()
        operation = condition.operation

        if operation == "EQUAL_TO":
            return is_equal(subject_attribute_value, wanted_value)
        elif operation == "NOT_EQUAL_TO":
            return is_equal(subject_attribute_value, wanted_value, invert=True)
        elif operation == "GREATER_THAN":
            return is_greater_than(
                subject_attribute_value,
                wanted_value,
                condition.curr_attribute.upper(),
            )
        elif operation == "LESS_THAN":
            return is_greater_than(
                subject_attribute_value,
                wanted_value,
                condition.curr_attribute.upper(),
                True,
            )
        elif operation == "GREATER_THAN_EQUAL_TO":
            return is_equal(subject_attribute_value, wanted_value) or is_greater_than(
                subject_attribute_value,
                wanted_value,
                condition.curr_attribute.upper(),
            )
        elif operation == "LESS_THAN_EQUAL_TO":
            return is_equal(subject_attribute_value, wanted_value) or is_greater_than(
                subject_attribute_value,
                wanted_value,
                condition.curr_attribute.upper(),
                True,
            )
        elif operation == "STARTS_WITH":
            return starts_with(subject_attribute_value, wanted_value)
        elif operation == "ENDS_WITH":
            return starts_with(subject_attribute_value, wanted_value, True)
        elif operation == "CONTAINS_STRING":
            return contains_string(subject_attribute_value, wanted_value)
        elif operation == "DOES_NOT_CONTAIN_STRING":
            return contains_string(subject_attribute_value, wanted_value, True)
        else:
            raise ValueError("Invalid Rule Operation Condition!")

    @staticmethod
    def evaluate_rule(requesting_subject: SubjectModel, rule: Rule) -> bool:
        return all(
            Policy_Enforcement_Point.evaluate_condition(requesting_subject, condition)
            for condition in rule.conditions
        )

    @staticmethod
    def enforce(requesting_subject: SubjectModel, policy: Policy) -> tuple[bool, list]:
        evaluation_type = policy.policy_type
        actions_allowed = []
        matching_rules = 0

        for rule in policy.rules:
            rule_matches = Policy_Enforcement_Point.evaluate_rule(
                requesting_subject, rule
            )

            if evaluation_type == "ALL" and not rule_matches:
                return False, []

            if rule_matches:
                matching_rules += 1
                if rule.access:
                    actions_allowed.extend(rule.action)

        if not policy.rules:
            return False, []

        if evaluation_type == "ALL":
            enforce = matching_rules == len(policy.rules)
        else:
            enforce = matching_rules > 0

        return enforce, actions_allowed


class Policy_Decision_Point:
    def __init__(self) -> None:
        pass

    @staticmethod
    def evaluate(
        requested_action: str,
        requesting_subject: SubjectModel,
        requested_Object: ObjectModel,
    ) -> bool:
        if requesting_subject.role == "platform_admin":
            return True
        policies = requested_Object.policies

        all_allowed_actions = set()

        for policy in policies:
            enforce, actions_allowed = Policy_Enforcement_Point.enforce(
                requesting_subject, policy
            )

            if not enforce:
                return False

            all_allowed_actions.update(actions_allowed)

        return requested_action in all_allowed_actions
