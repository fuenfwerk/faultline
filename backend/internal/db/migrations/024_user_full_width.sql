-- UI layout per user: let page content use the full window width instead of a centered column.
ALTER TABLE users ADD COLUMN full_width BOOLEAN NOT NULL DEFAULT false;
