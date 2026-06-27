from __future__ import annotations

from typing import List, Literal, Self
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator

OPERATIONS = {
    "EQUAL_TO",
    "NOT_EQUAL_TO",
    "GREATER_THAN",
    "LESS_THAN",
    "GREATER_THAN_EQUAL_TO",
    "LESS_THAN_EQUAL_TO",
    "STARTS_WITH",
    "ENDS_WITH",
    "CONTAINS_STRING",
    "DOES_NOT_CONTAIN_STRING",
}

class Condition(BaseModel):
    curr_subject: SubjectModel
    curr_attribute: str
    operation: str
    wanted_value: str

    @model_validator(mode="after")
    def validate_curr_subject_attribute_exists(self) -> Self:
        if not hasattr(self.curr_subject, self.curr_attribute):
            raise ValueError(
                f"Attribute '{self.curr_attribute} does not exist on {self.curr_subject.__class__.__name__}"
            )
        return self

    @model_validator(mode="after")
    def validate_condition_exists(self) -> Self:
        if self.operation not in OPERATIONS:
            raise ValueError(f"Not a valid operation: '{self.operation}")
        return self


class Rule(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    domain_name: str
    policy_id: str
    action: List[str]
    conditions: List[Condition]
    access: bool = Field(default=True)


class Policy(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    domain_name: str
    policy_name: str
    policy_type: Literal["ALL", "ANY"]
    rules: List[Rule]


class BaseAction(BaseModel):
    action_name: str
    model_config = ConfigDict(extra="allow")


class SystemAction(BaseAction):
    action_type: str = "SYSTEM"


class ItemAction(BaseAction):
    action_type: str = "ITEMS"
