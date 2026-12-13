const express = require('express');
const app = express();
const cors = require('cors');
app.use(cors());
app.get('/admin/users', (req, res) => { res.json([]); });
app.get('/profile/:id', async (req, res) => {
  const u = await User.findById(req.params.id);
  db.query(`SELECT * FROM t WHERE id = ${req.params.id}`);
  document.getElementById('x').innerHTML = req.query.q;
  console.log(u);
  res.send(u);
});
app.use(session({ cookie: { secure: false, httpOnly: false } }));
const KEY = "AKIAIOSFODNN7EXAMPLE";
const token = jwt.decode(req.headers.token);
app.listen(3000);
