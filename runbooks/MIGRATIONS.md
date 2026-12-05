# Database Management
MongoDB is schema-less, meaning strict migration scripts are largely unnecessary. However, if clearing the database for a clean presentation:
1. Open MongoDB Compass or `mongosh`.
2. Connect to `mongodb://localhost:27017/`.
3. Drop the `network_events` collection to reset all historical logs and trend graphs.
4. Leave `shieldops_rules` and `critical_files` intact unless resetting active monitor paths is explicitly required.