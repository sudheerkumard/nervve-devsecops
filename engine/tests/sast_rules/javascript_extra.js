const express = require("express");
const multer = require("multer");
const { ApolloServer } = require("apollo-server-express");

const app = express();

// ruleid: nervve.js.graphql-no-depth-limit
const s1 = new ApolloServer({ typeDefs, resolvers });
// ok: nervve.js.graphql-no-depth-limit
const s2 = new ApolloServer({ typeDefs, resolvers, validationRules: [depthLimit(7)] });

// ruleid: nervve.js.graphql-introspection-enabled
const s3 = new ApolloServer({ typeDefs, resolvers, introspection: true, validationRules: [] });
// ok: nervve.js.graphql-introspection-enabled
const s4 = new ApolloServer({ typeDefs, resolvers, introspection: false, validationRules: [] });

// ruleid: nervve.js.upload-without-limits
const up1 = multer({ dest: "uploads/" });
// ok: nervve.js.upload-without-limits
const up2 = multer({ dest: "uploads/", limits: { fileSize: 1e6 }, fileFilter: check });

// ruleid: nervve.js.admin-route-without-middleware
app.get("/admin/users", (req, res) => { res.json(users); });
// ok: nervve.js.admin-route-without-middleware
app.get("/admin/users", requireAdmin, (req, res) => { res.json(users); });
// ok: nervve.js.admin-route-without-middleware
app.get("/public/info", (req, res) => { res.json({}); });

function login(user, password, logger) {
  // ruleid: nervve.js.secret-written-to-log
  console.log("login", password);
  // ok: nervve.js.secret-written-to-log
  console.log("login", user);
}

app.get("/invoices/:id", (req, res) => {
  // ruleid: nervve.js.object-reference-from-request
  Invoice.findById(req.params.id);
  // ok: nervve.js.object-reference-from-request
  Invoice.findOne({ _id: req.params.id, owner: req.user.id });
});
