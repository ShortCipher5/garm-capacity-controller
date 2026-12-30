export default {
  "revision": 1,
  "previous": [
    {
      "id": "101",
      "owner_id": "11",
      "owner": "red",
      "name": "build",
      "archived": false,
      "disabled": false
    },
    {
      "id": "102",
      "owner_id": "12",
      "owner": "blue",
      "name": "build",
      "archived": false,
      "disabled": false
    }
  ],
  "candidate": [
    {
      "id": "101",
      "owner_id": "11",
      "owner": "red",
      "name": "build-next",
      "archived": false,
      "disabled": false
    },
    {
      "id": "103",
      "owner_id": "12",
      "owner": "blue",
      "name": "build",
      "archived": false,
      "disabled": false
    }
  ],
  "usage": [
    {
      "repository_id": "102"
    }
  ],
  "evidence": {
    "101": {
      "discovery": {
        "id": "101",
        "owner_id": "11",
        "revision": 1,
        "approved": true
      },
      "registration": {
        "id": "101",
        "owner_id": "11",
        "revision": 1,
        "approved": true,
        "registration": "one"
      },
      "route": {
        "id": "101",
        "owner_id": "11",
        "revision": 1,
        "approved": true,
        "registration": "one",
        "pool": "first"
      },
      "workflow": {
        "id": "101",
        "owner_id": "11",
        "revision": 1,
        "approved": true,
        "registration": "one",
        "pool": "first",
        "workflow": "42"
      }
    },
    "102": {
      "discovery": {
        "id": "102",
        "owner_id": "12",
        "revision": 1,
        "approved": true
      }
    }
  }
};
