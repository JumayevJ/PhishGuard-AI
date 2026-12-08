from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Register(StrictModel):
    email: EmailStr
    username: str = Field(min_length=2, max_length=60)
    password: str = Field(min_length=12, max_length=128)


class Login(StrictModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class PasswordChange(StrictModel):
    current_password: str = Field(max_length=128)
    new_password: str = Field(min_length=12, max_length=128)


class EmailRequest(StrictModel):
    email: EmailStr


class TokenRequest(StrictModel):
    token: str = Field(min_length=20, max_length=200)


class PasswordReset(TokenRequest):
    new_password: str = Field(min_length=12, max_length=128)


class URLRequest(StrictModel):
    url: str = Field(min_length=4, max_length=8192)


class EmailScanRequest(StrictModel):
    sender: str = Field(default="", max_length=254)
    reply_to: str = Field(default="", max_length=254)
    subject: str = Field(default="", max_length=998)
    content: str = Field(min_length=1, max_length=200_000)


class KeyRequest(StrictModel):
    name: str = Field(min_length=1, max_length=60)
    expires_days: int = Field(default=30, ge=1, le=365)
    scopes: list[Literal["scan:write", "scan:read"]] = Field(
        default=["scan:write", "scan:read"], min_length=1, max_length=2
    )


class AdminUpdate(StrictModel):
    role: Literal["USER", "ANALYST", "ADMIN"] | None = None
    is_active: bool | None = None
    current_password: str = Field(min_length=1, max_length=128)


class DeleteAccount(StrictModel):
    password: str = Field(min_length=1, max_length=128)


class ProfileUpdate(StrictModel):
    username: str = Field(min_length=2, max_length=60)
