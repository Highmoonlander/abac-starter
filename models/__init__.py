from typing import List, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from access_control.models import Condition, Policy


class SubjectModel(BaseModel):
    """Model Base Class"""

    id: str = Field(default_factory=lambda: str(uuid4()))
    clearance: str
    model_config = ConfigDict(extra="allow")


class ObjectModel(BaseModel):
    """Model Base Class"""

    id: str = Field(default_factory=lambda: str(uuid4()))
    clearance: str
    policies: List[Policy]
    model_config = ConfigDict(extra="allow")


class User(SubjectModel):
    first_name: str
    last_name: str
    email: str
    role: Literal["platform_admin", "domain_admin", "manager", "user"] = Field(
        default="user"
    )
    accessible_domains: List[str]


class Collection(ObjectModel):
    domain_name: str
    collection_name: str
    uploaded_by: User


Condition.model_rebuild(_types_namespace={"SubjectModel": SubjectModel})
