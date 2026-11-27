import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("vulnerability_tracking", sa.Column("glpi_ticket_id", sa.Integer(), nullable=True))
    op.add_column("vulnerability_tracking", sa.Column("glpi_ticket_created_by", sa.String(128), nullable=True))
    op.add_column(
        "vulnerability_tracking", sa.Column("glpi_ticket_created_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.create_index("ix_vulnerability_tracking_glpi_ticket_id", "vulnerability_tracking", ["glpi_ticket_id"])


def downgrade() -> None:
    op.drop_index("ix_vulnerability_tracking_glpi_ticket_id", table_name="vulnerability_tracking")
    op.drop_column("vulnerability_tracking", "glpi_ticket_created_at")
    op.drop_column("vulnerability_tracking", "glpi_ticket_created_by")
    op.drop_column("vulnerability_tracking", "glpi_ticket_id")
