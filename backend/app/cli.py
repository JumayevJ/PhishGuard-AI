import argparse
import getpass
import json

from sqlalchemy import select, update

from app.db.session import SessionLocal
from app.ml.inference import load_model
from app.models.entities import AuditLog, MLModel, User
from app.security.auth import hasher


def main():
    parser = argparse.ArgumentParser(description="PhishGuard operator commands")
    sub = parser.add_subparsers(dest="command", required=True)
    admin = sub.add_parser("create-admin")
    admin.add_argument("--email", required=True)
    admin.add_argument("--username", required=True)
    model = sub.add_parser("register-model")
    model.add_argument("kind", choices=["url", "email"])
    sub.add_parser("retention")
    args = parser.parse_args()
    with SessionLocal() as db:
        if args.command == "create-admin":
            from email_validator import validate_email

            email = validate_email(args.email, check_deliverability=False).normalized.lower()
            if db.scalar(select(User).where(User.email == email)):
                parser.error(
                    "Account exists. Use an authenticated administrator to change its role."
                )
            password = getpass.getpass("Administrator password (12+ characters): ")
            if not 12 <= len(password) <= 128 or password != getpass.getpass("Repeat password: "):
                parser.error("Passwords must match and contain 12–128 characters")
            user = User(
                email=email,
                username=args.username,
                password_hash=hasher.hash(password),
                role="ADMIN",
            )
            db.add(user)
            db.flush()
            db.add(
                AuditLog(
                    actor_user_id=user.id,
                    action="admin_bootstrap",
                    resource_type="user",
                    resource_id=user.id,
                )
            )
            db.commit()
            print("Administrator created without default credentials.")
        elif args.command == "register-model":
            loaded = load_model(args.kind)
            if not loaded:
                parser.error("No validated local artifact found")
            _, meta = loaded
            db.execute(
                update(MLModel).where(MLModel.model_type == args.kind).values(is_active=False)
            )
            row = db.scalar(select(MLModel).where(MLModel.version == meta["version"]))
            if row:
                row.is_active = True
            else:
                db.add(
                    MLModel(
                        name=meta["algorithm"],
                        version=meta["version"],
                        model_type=args.kind,
                        metrics=meta["metrics"],
                        dataset_metadata=meta["dataset"],
                        artifact_checksum=meta["sha256"],
                        is_active=True,
                    )
                )
            db.add(
                AuditLog(
                    action="model_register",
                    resource_type="model",
                    sanitized_metadata={"version": meta["version"]},
                )
            )
            db.commit()
            print("Trusted local model registered. Restart API workers after replacing artifacts.")
        else:
            from app.workers.tasks import cleanup

            print(json.dumps(cleanup.apply().get()))


if __name__ == "__main__":
    main()
