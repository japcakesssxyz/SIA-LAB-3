const express = require('express');
const path = require('path');
const bcrypt = require('bcrypt');

const app = express();
app.use(express.json({ limit: '3mb' }));
app.use(express.static(path.join(__dirname, 'public')));

let users = [];
let nextId = 1;
const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const findUserById = (id) => users.find((u) => u.id === Number(id));
const findUserByEmail = (email) =>
  users.find((u) => u.email.toLowerCase() === String(email).toLowerCase());

const sanitizeUser = (user) => {
  if (!user) return null;
  const { password, ...safe } = user;
  return safe;
};

const normalizeRole = (role) => {
  if (role === 'admin') return 'admin';
  if (role === 'staff') return 'staff';
  return 'user';
};

app.get('/api/users', (req, res) => {
  res.json(users.map(sanitizeUser));
});

app.post('/api/users', async (req, res) => {
  const { name, email, password, role } = req.body;

  if (!name || !email || !password) {
    return res.status(400).json({ error: 'Name, email, and password are required.' });
  }

  if (typeof password !== 'string' || password.length < 6) {
    return res.status(400).json({ error: 'Password must be at least 6 characters.' });
  }

  if (typeof email !== 'string' || !emailRegex.test(email)) {
    return res.status(400).json({ error: 'Invalid email format.' });
  }

  if (findUserByEmail(email)) {
    return res.status(409).json({ error: 'Email already registered.' });
  }

  const hashedPassword = await bcrypt.hash(password, 10);

  const newUser = {
    id: nextId++,
    name,
    email,
    password: hashedPassword,
    role: normalizeRole(role),
  };

  users.push(newUser);
  res.status(201).json({
    message: 'User created successfully',
    user: sanitizeUser(newUser),
  });
});

app.get('/api/users/:id', (req, res) => {
  const id = parseInt(req.params.id, 10);
  if (isNaN(id)) {
    return res.status(400).json({ error: 'Invalid user ID.' });
  }

  const user = findUserById(id);
  if (!user) {
    return res.status(404).json({ error: 'User not found.' });
  }

  res.json(sanitizeUser(user));
});

app.put('/api/users/:id', async (req, res) => {
  const id = parseInt(req.params.id, 10);
  if (isNaN(id)) {
    return res.status(400).json({ error: 'Invalid user ID.' });
  }

  const { name, email, password, role } = req.body;

  if (!name || !email) {
    return res.status(400).json({ error: 'Name and email are required.' });
  }

  if (password !== undefined && password !== '' && (typeof password !== 'string' || password.length < 6)) {
    return res.status(400).json({ error: 'Password must be at least 6 characters.' });
  }

  if (typeof email !== 'string' || !emailRegex.test(email)) {
    return res.status(400).json({ error: 'Invalid email format.' });
  }

  const user = findUserById(id);
  if (!user) {
    return res.status(404).json({ error: 'User not found.' });
  }

  const existing = findUserByEmail(email);
  if (existing && existing.id !== id) {
    return res.status(409).json({ error: 'Email already registered.' });
  }

  user.name = name;
  user.email = email;
  if (password) user.password = await bcrypt.hash(password, 10);
  if (role !== undefined) user.role = normalizeRole(role);

  res.json({
    message: 'User updated successfully',
    user: sanitizeUser(user),
  });
});

app.delete('/api/users/:id', (req, res) => {
  const id = parseInt(req.params.id, 10);
  if (isNaN(id)) {
    return res.status(400).json({ error: 'Invalid user ID.' });
  }

  const index = users.findIndex((u) => u.id === id);
  if (index === -1) {
    return res.status(404).json({ error: 'User not found.' });
  }

  if (users[index].role === 'admin') {
    return res.status(403).json({ error: 'Admin accounts cannot be deleted.' });
  }

  users.splice(index, 1);
  res.status(204).send();
});

app.post('/api/register', async (req, res) => {
  const { name, email, password, confirmPassword } = req.body;

  if (!name || !email || !password || !confirmPassword) {
    return res.status(400).json({ error: 'Name, email, password, and confirm password are required.' });
  }

  if (typeof email !== 'string' || !emailRegex.test(email)) {
    return res.status(400).json({ error: 'Invalid email format.' });
  }

  if (typeof password !== 'string' || password.length < 6) {
    return res.status(400).json({ error: 'Password must be at least 6 characters.' });
  }

  if (password !== confirmPassword) {
    return res.status(400).json({ error: 'Passwords do not match.' });
  }

  if (findUserByEmail(email)) {
    return res.status(409).json({ error: 'Email already registered.' });
  }

  const newUser = {
    id: nextId++,
    name: name.trim(),
    email,
    password: await bcrypt.hash(password, 10),
    role: 'user',
  };

  users.push(newUser);
  res.status(201).json({
    message: 'Registration successful',
    user: sanitizeUser(newUser),
  });
});

app.post('/api/login', async (req, res) => {
  const { email, password } = req.body;

  if (!email || !password) {
    return res.status(400).json({ error: 'Email and password are required.' });
  }

  const user = findUserByEmail(email);

  const passwordMatches = user ? await bcrypt.compare(password, user.password) : false;
  if (!passwordMatches) {
    return res.status(401).json({ error: 'Invalid email or password.' });
  }

  let redirectTo = '/user.html';
  if (user.role === 'admin') redirectTo = '/admin.html';
  else if (user.role === 'staff') redirectTo = '/staff.html';

  res.json({
    message: 'Login successful',
    user: sanitizeUser(user),
    redirectTo,
  });
});

app.put('/api/profile/:id', async (req, res) => {
  const id = parseInt(req.params.id, 10);
  if (isNaN(id)) {
    return res.status(400).json({ error: 'Invalid user ID.' });
  }

  const { name, email, currentPassword, password } = req.body;
  if (!name || !email || !currentPassword) {
    return res.status(400).json({ error: 'Name, email, and current password are required.' });
  }

  if (typeof email !== 'string' || !emailRegex.test(email)) {
    return res.status(400).json({ error: 'Invalid email format.' });
  }

  const user = findUserById(id);
  if (!user) {
    return res.status(404).json({ error: 'User not found.' });
  }

  const currentPasswordMatches = await bcrypt.compare(currentPassword, user.password);
  if (!currentPasswordMatches) {
    return res.status(401).json({ error: 'Current password is incorrect.' });
  }

  const existing = findUserByEmail(email);
  if (existing && existing.id !== id) {
    return res.status(409).json({ error: 'Email already registered.' });
  }

  if (password && (typeof password !== 'string' || password.length < 6)) {
    return res.status(400).json({ error: 'New password must be at least 6 characters.' });
  }

  user.name = name.trim();
  user.email = email;
  if (password) user.password = await bcrypt.hash(password, 10);

  res.json({
    message: 'Profile updated successfully',
    user: sanitizeUser(user),
  });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
  console.log(`Login page: http://localhost:${PORT}/login.html`);
  console.log(`Registration page: http://localhost:${PORT}/register.html`);
});
