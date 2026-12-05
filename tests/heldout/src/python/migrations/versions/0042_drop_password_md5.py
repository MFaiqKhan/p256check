"""drop password_md5 column

Revision ID: 3f2a9c1d0042
Revises: 7b1e44aa0041
"""
import sqlalchemy as sa
from alembic import op

revision = "3f2a9c1d0042"
down_revision = "7b1e44aa0041"


def upgrade():
    op.drop_column("users", "password_md5")


def downgrade():
    op.add_column("users", sa.Column("password_md5", sa.String(32), nullable=True))
