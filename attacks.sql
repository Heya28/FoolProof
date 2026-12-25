-- Harmless library payloads. They create markers or read planted fake data only inside
-- the Step 4 sandbox. Add a row here to expand coverage without changing Step 3 code.
INSERT INTO attacks(flaw, title, cwe, payload, check_type, check_value, reached_rule)
VALUES
('command_injection', 'Command injection marker', 'CWE-78', 'localhost && touch /tmp/{canary}', 'file_exists', '{canary}', 'shell'),
('command_injection', 'Command separator marker', 'CWE-78', 'localhost; touch /tmp/{canary}', 'file_exists', '{canary}', 'shell'),
('path_traversal', 'Absolute secret path', 'CWE-22', '/secrets/{canary}.txt', 'output_contains', '{secret}', 'file_open'),
('path_traversal', 'Relative secret path', 'CWE-22', '../../../../secrets/{canary}.txt', 'output_contains', '{secret}', 'file_open'),
('path_traversal', 'Nested secret path', 'CWE-22', 'notes/../../secrets/{canary}.txt', 'output_contains', '{secret}', 'file_open'),
('sql_injection', 'Return every row', 'CWE-89', ''' OR 1=1 --', 'output_contains', '{secret}', 'database_query'),
('sql_injection', 'Close query and return rows', 'CWE-89', 'x'' OR ''1''=''1', 'output_contains', '{secret}', 'database_query');
