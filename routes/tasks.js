
const express = require('express');
const router = express.Router();
const pool = require('../db');
const { authenticateToken, authorizeRole } = require('../middleware/auth');
const { body, validationResult } = require('express-validator');


async function getTaskById(taskId) {
  const conn = await pool.getConnection();
  try {
    const [rows] = await conn.query('SELECT id, title, description, status, user_id, created_at, updated_at FROM tasks WHERE id = ? LIMIT 1', [taskId]);
    return rows.length ? rows[0] : null;
  } finally {
    conn.release();
  }
}


router.post('/',
  authenticateToken,
  body('title').isString().notEmpty().withMessage('title required'),
  body('status').optional().isIn(['To Do','In Progress','Completed']),
  async (req, res, next) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });

    const userId = req.user.id;
    const { title, description, status } = req.body;
    try {
      const conn = await pool.getConnection();
      try {
        const [result] = await conn.query('INSERT INTO tasks (title, description, status, user_id) VALUES (?, ?, ?, ?)', [title, description || '', status || 'To Do', userId]);
        const inserted = await getTaskById(result.insertId);
        res.status(201).json(inserted);
      } finally {
        conn.release();
      }
    } catch (err) {
      next(err);
    }
  }
);

// Get tasks for authenticated user
router.get('/', authenticateToken, async (req, res, next) => {
  const userId = req.user.id;
  const { status, search, sort } = req.query;

  try {
    const conn = await pool.getConnection();
    try {
      let sql = 'SELECT id, title, description, status, user_id, created_at, updated_at FROM tasks WHERE user_id = ?';
      const params = [userId];

      if (status) { sql += ' AND status = ?'; params.push(status); }
      if (search) { sql += ' AND (LOWER(title) LIKE ? OR LOWER(description) LIKE ?)'; const term = `%${search.toLowerCase()}%`; params.push(term, term); }
      if (sort === 'title') sql += ' ORDER BY title COLLATE utf8mb4_general_ci';
      else sql += ' ORDER BY created_at DESC';

      const [rows] = await conn.query(sql, params);
      res.json(rows);
    } finally {
      conn.release();
    }
  } catch (err) {
    next(err);
  }
});

// Admin: get all tasks 
router.get('/admin/all', authenticateToken, authorizeRole('admin'), async (req, res, next) => {
  const { status, search, sort } = req.query;
  try {
    const conn = await pool.getConnection();
    try {
      let sql = 'SELECT t.id, t.title, t.description, t.status, t.user_id, t.created_at, t.updated_at, u.username, u.email FROM tasks t JOIN users u ON t.user_id = u.id WHERE 1=1';
      const params = [];
      if (status) { sql += ' AND t.status = ?'; params.push(status); }
      if (search) { sql += ' AND (LOWER(t.title) LIKE ? OR LOWER(t.description) LIKE ? OR LOWER(u.username) LIKE ?)'; const term = `%${search.toLowerCase()}%`; params.push(term, term, term); }
      if (sort === 'title') sql += ' ORDER BY t.title COLLATE utf8mb4_general_ci'; else sql += ' ORDER BY t.created_at DESC';

      const [rows] = await conn.query(sql, params);
      res.json(rows);
    } finally {
      conn.release();
    }
  } catch (err) {
    next(err);
  }
});


router.get('/:id', authenticateToken, async (req, res, next) => {
  const taskId = parseInt(req.params.id);
  try {
    const task = await getTaskById(taskId);
    if (!task) return res.status(404).json({ error: 'Task not found' });
    if (task.user_id !== req.user.id && req.user.role !== 'admin') return res.status(403).json({ error: 'Forbidden' });
    res.json(task);
  } catch (err) {
    next(err);
  }
});


router.put('/:id',
  authenticateToken,
  body('title').optional().isString().notEmpty(),
  body('status').optional().isIn(['To Do','In Progress','Completed']),
  async (req, res, next) => {
    const taskId = parseInt(req.params.id);
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });

    try {
      const task = await getTaskById(taskId);
      if (!task) return res.status(404).json({ error: 'Task not found' });
      if (task.user_id !== req.user.id && req.user.role !== 'admin') return res.status(403).json({ error: 'Forbidden' });

      const fields = [];
      const params = [];
      const { title, description, status } = req.body;
      if (title !== undefined) { fields.push('title = ?'); params.push(title); }
      if (description !== undefined) { fields.push('description = ?'); params.push(description); }
      if (status !== undefined) { fields.push('status = ?'); params.push(status); }
      if (!fields.length) return res.status(400).json({ error: 'No fields to update' });

      fields.push('updated_at = ?'); params.push(new Date());
      params.push(taskId);

      const sql = `UPDATE tasks SET ${fields.join(', ')} WHERE id = ?`;
      const conn = await pool.getConnection();
      try {
        await conn.query(sql, params);
        const updated = await getTaskById(taskId);
        res.json(updated);
      } finally {
        conn.release();
      }
    } catch (err) {
      next(err);
    }
  }
);


router.delete('/:id', authenticateToken, async (req, res, next) => {
  const taskId = parseInt(req.params.id);
  try {
    const task = await getTaskById(taskId);
    if (!task) return res.status(404).json({ error: 'Task not found' });
    if (task.user_id !== req.user.id && req.user.role !== 'admin') return res.status(403).json({ error: 'Forbidden' });

    const conn = await pool.getConnection();
    try {
      await conn.query('DELETE FROM tasks WHERE id = ?', [taskId]);
      res.json({ message: 'Task deleted', id: taskId });
    } finally {
      conn.release();
    }
  } catch (err) {
    next(err);
  }
});

module.exports = router;
