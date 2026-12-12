CREATE TABLE books (
  id INTEGER PRIMARY KEY,
  title TEXT NOT NULL,
  stock INTEGER NOT NULL
);
CREATE TABLE orders (
  id INTEGER PRIMARY KEY,
  book_id INTEGER NOT NULL,
  status TEXT NOT NULL,
  FOREIGN KEY (book_id) REFERENCES books(id)
);
CREATE TABLE active_panels (
  chat_id TEXT NOT NULL,
  message_id TEXT NOT NULL,
  panel_type TEXT NOT NULL,
  retired INTEGER NOT NULL DEFAULT 0
);
