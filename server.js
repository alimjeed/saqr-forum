require('dotenv').config();

const express = require('express');
const multer = require('multer');
const session = require('express-session');
const { Pool } = require('pg');
const PgSession = require('connect-pg-simple')(session);
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const { createClient } = require('@supabase/supabase-js');

const app = express();
app.set('trust proxy', 1);

const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SECRET_KEY
);
console.log('فحص إعدادات Supabase:', {
  urlExists: Boolean(process.env.SUPABASE_URL),
  databaseUrlExists: Boolean(process.env.SUPABASE_DATABASE_URL),
  databaseUrlValid: (() => {
    try {
      new URL(process.env.SUPABASE_DATABASE_URL);
      return true;
    } catch {
      return false;
    }
  })()
});
const pgPool = new Pool({
  connectionString: process.env.SUPABASE_DATABASE_URL.split('?')[0],
  ssl: {
    ca: fs.readFileSync(path.join(__dirname, 'supabase-ca.crt'), 'utf8')
  }
});

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));

app.use(session({
  store: new PgSession({
    pool: pgPool,
    tableName: 'sessions',
    createTableIfMissing: false
  }),
  secret: process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex'),
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: 'auto',
    sameSite: 'lax',
    maxAge: 24 * 60 * 60 * 1000
  }
}));

app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.get('/api/visitors', async (req, res) => {
  try {
    req.session.visitorTracked = true;
    const visitorId = req.sessionID;

    await pgPool.query(`
      CREATE TABLE IF NOT EXISTS visitor_presence (
        visitor_id TEXT PRIMARY KEY,
        last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `);

    await pgPool.query(`
      CREATE TABLE IF NOT EXISTS visitor_visits (
        visitor_id TEXT PRIMARY KEY,
        first_seen TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `);

    await pgPool.query(
      'INSERT INTO visitor_presence (visitor_id, last_seen) VALUES ($1, NOW()) ON CONFLICT (visitor_id) DO UPDATE SET last_seen = NOW()',
      [visitorId]
    );

    await pgPool.query(
      'INSERT INTO visitor_visits (visitor_id) VALUES ($1) ON CONFLICT (visitor_id) DO NOTHING',
      [visitorId]
    );

    await pgPool.query(
      "DELETE FROM visitor_presence WHERE last_seen < NOW() - INTERVAL '1 day'"
    );

    const online = await pgPool.query(
      "SELECT COUNT(*) FROM visitor_presence WHERE last_seen > NOW() - INTERVAL '2 minutes'"
    );

    const total = await pgPool.query(
      'SELECT COUNT(*) FROM visitor_visits'
    );

    res.set('Cache-Control', 'no-store');
    res.json({
      online: Number(online.rows[0].count),
      total: Number(total.rows[0].count)
    });
  } catch (error) {
    console.error('Visitor counter error:', error.message);
    res.status(500).json({ message: 'تعذر تحميل عدّادات الزوار' });
  }
});

app.post('/api/register', async (req, res) => {
  try {
    const username = String(req.body.username || '').trim();
    const displayName = String(req.body.display_name || '').trim();
    const password = String(req.body.password || '');

    if (username.length < 3 || username.length > 30) {
      return res.status(400).json({message:'اسم المستخدم يجب أن يكون بين 3 و30 حرفاً'});
    }

    if (displayName.length < 2 || displayName.length > 30) {
      return res.status(400).json({message:'الاسم الظاهر يجب أن يكون بين حرفين و30 حرفاً'});
    }

    if (password.length < 8) {
      return res.status(400).json({message:'كلمة المرور يجب أن تكون 8 أحرف على الأقل'});
    }

    const { data: users, error: findError } = await supabase
      .from('profiles')
      .select('username');

    if (findError) throw findError;

    if (users.some(u => u.username.toLowerCase() === username.toLowerCase())) {
      return res.status(409).json({message:'اسم المستخدم موجود مسبقاً'});
    }

    const salt = crypto.randomBytes(16).toString('hex');
    const hash = crypto.scryptSync(password, salt, 64).toString('hex');

    const { error } = await supabase.from('profiles').insert({
      username,
      display_name: displayName,
      password_salt: salt,
      password_hash: hash
    });

    if (error) throw error;

    req.session.username = username;
    res.json({message:'تم إنشاء الحساب بنجاح!'});
  } catch (error) {
    console.error('Register error:', error.message);
    res.status(500).json({message:'حدث خطأ أثناء إنشاء الحساب'});
  }
});

app.post('/api/login', async (req, res) => {
  try {
    const username = String(req.body.username || '').trim();
    const password = String(req.body.password || '');

    const { data: users, error } = await supabase
      .from('profiles')
      .select('username,password_salt,password_hash');

    if (error) throw error;

    const user = users.find(
      u => u.username.toLowerCase() === username.toLowerCase()
    );

    if (!user || !user.password_salt || !user.password_hash) {
      return res.status(401).json({message:'اسم المستخدم أو كلمة المرور غير صحيحة'});
    }

    const hash = crypto.scryptSync(password, user.password_salt, 64);
    const savedHash = Buffer.from(user.password_hash, 'hex');

    if (savedHash.length !== hash.length ||
        !crypto.timingSafeEqual(hash, savedHash)) {
      return res.status(401).json({message:'اسم المستخدم أو كلمة المرور غير صحيحة'});
    }

    await new Promise((resolve, reject) => {
      req.session.regenerate(err => {
        if (err) return reject(err);
        resolve();
      });
    });

    req.session.username = user.username;

    await new Promise((resolve, reject) => {
      req.session.save(err => {
        if (err) return reject(err);
        resolve();
      });
    });

    res.json({message:'أهلاً بك في منتدى الصقر المغوار!'});
  } catch (error) {
    console.error('Login error:', error.message);
    res.status(500).json({message:'حدث خطأ أثناء تسجيل الدخول'});
  }
});

app.get('/api/me', async (req, res) => {
  try {
    if (!req.session.username) {
      return res.json({username: null, avatar_url: null});
    }

    const profile = await getProfile(req.session.username);
    res.json({
      username: profile.username,
      display_name: profile.display_name || null,
      avatar_url: profile.avatar_url || null,
      is_admin: isAdmin(req)
    });
  } catch (error) {
    console.error('Profile error:', error.message);
    res.status(500).json({message: 'تعذر تحميل بيانات العضو'});
  }
});

app.post('/api/logout', (req, res) => {
  req.session.destroy(err => {
    if (err) {
      return res.status(500).json({message:'تعذر تسجيل الخروج'});
    }

    res.clearCookie('connect.sid', {
      path: '/',
      httpOnly: true,
      sameSite: 'lax',
      secure: req.secure
    });

    res.json({message:'تم تسجيل الخروج'});
  });
});

function isAdmin(req) {
  const adminUsername = String(process.env.ADMIN_USERNAME || '').trim().toLowerCase();
  const currentUsername = String(req.session.username || '').trim().toLowerCase();

  return Boolean(adminUsername && currentUsername && currentUsername === adminUsername);
}

async function getProfile(username) {
  const { data, error } = await supabase
    .from('profiles')
    .select('id,username,display_name,avatar_url')
    .eq('username', username)
    .single();

  if (error) throw error;
  return data;
}

app.get('/api/posts', async (req, res) => {
  try {
    const { data: posts, error: postsError } = await supabase
      .from('posts')
      .select('*')
      .order('created_at', {ascending:false});

    if (postsError) throw postsError;

    const { data: profiles, error: profilesError } = await supabase
      .from('profiles')
      .select('id,username,display_name,avatar_url');

    if (profilesError) throw profilesError;

    const { data: comments, error: commentsError } = await supabase
      .from('comments')
      .select('*')
      .order('created_at', {ascending:true});

    if (commentsError) throw commentsError;

    const { data: likes, error: likesError } = await supabase
      .from('likes')
      .select('*');

    if (likesError) throw likesError;

    const currentProfile = profiles.find(
      profile => profile.username === req.session.username
    );

    const names = Object.fromEntries(profiles.map(p => [p.id, p.display_name || 'عضو']));
    const avatars = Object.fromEntries(profiles.map(p => [p.id, p.avatar_url || null]));

    const result = posts.map(post => ({
      id: post.id,
      canDelete: Boolean(currentProfile && post.user_id === currentProfile.id),
      username: names[post.user_id] || 'عضو',
      avatar: avatars[post.user_id] || null,
      title: post.title,
      content: post.content,
      image: post.image_url,
      video: post.video_url,
      youtube: post.youtube_url,
      date: post.created_at,
      likes: likes
        .filter(l => l.post_id === post.id)
        .map(l => names[l.user_id] || 'عضو'),
      comments: comments
        .filter(c => c.post_id === post.id)
        .map(c => ({
          id: c.id,
          parent_comment_id: c.parent_comment_id || null,
          username: names[c.user_id] || 'عضو',
          avatar: avatars[c.user_id] || null,
          content: c.content,
          date: c.created_at
        }))
    }));

    res.json(result);
  } catch (error) {
    console.error('Posts error:', error.message);
    res.status(500).json({message:'خطأ في تحميل المواضيع'});
  }
});

const storage = multer.memoryStorage();

const upload = multer({
  storage,
  limits: {fileSize: 5 * 1024 * 1024},
  fileFilter: (req, file, cb) => {
    if (/^image\/(jpeg|png|gif|webp)$/.test(file.mimetype)) {
      cb(null, true);
    } else {
      cb(new Error('يسمح بملفات الصور فقط'));
    }
  }
});

const postUpload = multer({
  storage,
  limits: {
    fileSize: 50 * 1024 * 1024,
    files: 2
  },
  fileFilter: (req, file, cb) => {
    const allowedImage = /^image\/(jpeg|png|gif|webp)$/.test(file.mimetype);
    const allowedVideo = /^video\/(mp4|webm)$/.test(file.mimetype);

    if (allowedImage || allowedVideo) {
      cb(null, true);
    } else {
      cb(new Error('يسمح بصور JPG وPNG وGIF وWebP وفيديو MP4 وWebM فقط'));
    }
  }
});

app.post('/api/posts',
  (req, res, next) => {
    if (!req.session.username) {
      return res.status(401).json({message:'سجل الدخول أولاً'});
    }
    next();
  },
  postUpload.fields([
    {name: 'image', maxCount: 1},
    {name: 'video', maxCount: 1}
  ]),
  (req, res, next) => {
    req.file = req.files?.image?.[0] || null;
    req.videoFile = req.files?.video?.[0] || null;
    next();
  },
  async (req, res) => {
    let uploadedImagePath = null;
    let uploadedVideoPath = null;

    try {
      const title = String(req.body.title || '').trim();
      const content = String(req.body.content || '').trim();

      if (!title || !content) {
        return res.status(400).json({message:'اكتب العنوان والمحتوى'});
      }

      if (req.file && req.file.size > 5 * 1024 * 1024) {
        return res.status(400).json({message:'حجم الصورة يجب ألا يتجاوز 5 ميغابايت'});
      }

      let youtube = null;
      const youtubeInput = String(req.body.youtube_url || '').trim();

      if (youtubeInput) {
        try {
          const url = new URL(youtubeInput);
          const allowedHosts = [
            'youtube.com',
            'www.youtube.com',
            'm.youtube.com',
            'youtu.be'
          ];

          if (!['http:', 'https:'].includes(url.protocol) ||
              !allowedHosts.includes(url.hostname) ||
              url.port) {
            throw new Error('رابط غير مسموح');
          }

          let videoId = '';

          if (url.hostname === 'youtu.be') {
            videoId = url.pathname.slice(1);
          } else if (url.pathname === '/watch') {
            videoId = url.searchParams.get('v') || '';
          } else {
            const match = url.pathname.match(
              /^\/(?:shorts|embed)\/([A-Za-z0-9_-]{11})\/?$/
            );
            if (match) videoId = match[1];
          }

          if (!/^[A-Za-z0-9_-]{11}$/.test(videoId)) {
            throw new Error('معرّف الفيديو غير صالح');
          }

          if (req.videoFile) {
            return res.status(400).json({
              message: 'اختر فيديو من الهاتف أو رابط YouTube، وليس الاثنين معاً'
            });
          }

          youtube = 'https://www.youtube.com/watch?v=' + videoId;
        } catch {
          return res.status(400).json({
            message: 'رابط YouTube غير صالح. تحقق من الرابط وحاول مجدداً'
          });
        }
      }

      const profile = await getProfile(req.session.username);
      let image = null;
      let video = null;

      if (req.file) {
        const extensions = {
          'image/jpeg': '.jpg',
          'image/png': '.png',
          'image/gif': '.gif',
          'image/webp': '.webp'
        };

        uploadedImagePath = crypto.randomUUID() + extensions[req.file.mimetype];

        const {error: uploadError} = await supabase.storage
          .from('forum-images')
          .upload(uploadedImagePath, req.file.buffer, {
            contentType: req.file.mimetype,
            upsert: false
          });

        if (uploadError) throw uploadError;

        const {data: publicData} = supabase.storage
          .from('forum-images')
          .getPublicUrl(uploadedImagePath);

        image = publicData.publicUrl;
      }

      if (req.videoFile) {
        const videoExtensions = {
          'video/mp4': '.mp4',
          'video/webm': '.webm'
        };

        uploadedVideoPath = crypto.randomUUID() +
          videoExtensions[req.videoFile.mimetype];

        const {error: videoUploadError} = await supabase.storage
          .from('forum-videos')
          .upload(uploadedVideoPath, req.videoFile.buffer, {
            contentType: req.videoFile.mimetype,
            upsert: false
          });

        if (videoUploadError) throw videoUploadError;

        const {data: videoPublicData} = supabase.storage
          .from('forum-videos')
          .getPublicUrl(uploadedVideoPath);

        video = videoPublicData.publicUrl;
      }

      const {error} = await supabase.from('posts').insert({
        user_id: profile.id,
        title,
        content,
        image_url: image,
        video_url: video,
        youtube_url: youtube
      });

      if (error) throw error;

      res.json({message:'تم نشر الموضوع بنجاح'});
    } catch (error) {
      if (uploadedImagePath) {
        await supabase.storage.from('forum-images').remove([uploadedImagePath]);
      }

      if (uploadedVideoPath) {
        await supabase.storage.from('forum-videos').remove([uploadedVideoPath]);
      }

      console.error('Create post error:', error.message);
      res.status(500).json({message:'تعذر نشر الموضوع'});
    }
  }
);

app.post('/api/profile/avatar', upload.single('avatar'), async (req, res) => {
  console.log('وصل طلب رفع الصورة');
  let uploadedPath = null;

  try {
    if (!req.session.username) {
      return res.status(401).json({message: 'سجل الدخول أولاً'});
    }

    if (!req.file) {
      return res.status(400).json({message: 'اختر صورة أولاً'});
    }

    const profile = await getProfile(req.session.username);

    const extensions = {
      'image/jpeg': '.jpg',
      'image/png': '.png',
      'image/gif': '.gif',
      'image/webp': '.webp'
    };

    uploadedPath = 'avatars/' + crypto.randomUUID() +
      extensions[req.file.mimetype];

    const {error: uploadError} = await supabase.storage
      .from('forum-images')
      .upload(uploadedPath, req.file.buffer, {
        contentType: req.file.mimetype,
        upsert: false
      });

    if (uploadError) throw uploadError;

    const {data: publicData} = supabase.storage
      .from('forum-images')
      .getPublicUrl(uploadedPath);

    const avatarUrl = publicData.publicUrl;

    const {error: updateError} = await supabase
      .from('profiles')
      .update({avatar_url: avatarUrl})
      .eq('id', profile.id);

    if (updateError) throw updateError;

    res.json({
      message: 'تم حفظ الصورة الشخصية بنجاح',
      avatar_url: avatarUrl
    });
  } catch (error) {
    if (uploadedPath) {
      await supabase.storage.from('forum-images').remove([uploadedPath]);
    }

    console.error('Avatar upload error:', error.message);
    res.status(500).json({message: 'تعذر حفظ الصورة الشخصية'});
  }
});


app.patch('/api/profile/display-name', async (req, res) => {
  try {
    if (!req.session.username) {
      return res.status(401).json({message: 'سجل الدخول أولاً'});
    }

    const displayName = String(req.body.display_name || '').trim();

    if (displayName.length < 2 || displayName.length > 30) {
      return res.status(400).json({
        message: 'الاسم الظاهر يجب أن يكون بين حرفين و30 حرفاً'
      });
    }

    const profile = await getProfile(req.session.username);

    const {error} = await supabase
      .from('profiles')
      .update({display_name: displayName})
      .eq('id', profile.id);

    if (error) throw error;

    res.json({
      message: 'تم تحديث اسمك الظاهر بنجاح',
      display_name: displayName
    });
  } catch (error) {
    console.error('Display name update error:', error.message);
    res.status(500).json({message: 'تعذر تحديث الاسم الظاهر'});
  }
});

async function addNotification(username, actor, postId, type) {
  if (username === actor) return;

  const { error } = await supabase.from('notifications').insert({
    id: crypto.randomUUID(),
    username,
    actor,
    post_id: postId,
    type,
    is_read: false
  });

  if (error) throw error;
}

app.post('/api/posts/:id/like', async (req, res) => {
  try {
    if (!req.session.username) {
      return res.status(401).json({message:'سجل الدخول أولاً'});
    }

    const profile = await getProfile(req.session.username);

    const { data: post, error: postError } = await supabase
      .from('posts')
      .select('id,user_id')
      .eq('id', req.params.id)
      .single();

    if (postError || !post) {
      return res.status(404).json({message:'الموضوع غير موجود'});
    }

    const { data: existing, error: likeError } = await supabase
      .from('likes')
      .select('post_id')
      .eq('post_id', post.id)
      .eq('user_id', profile.id);

    if (likeError) throw likeError;

    if (existing.length) {
      const { error } = await supabase
        .from('likes')
        .delete()
        .eq('post_id', post.id)
        .eq('user_id', profile.id);

      if (error) throw error;
    } else {
      const { error } = await supabase.from('likes').insert({
        post_id: post.id,
        user_id: profile.id
      });

      if (error) throw error;

      const { data: owner, error: ownerError } = await supabase
        .from('profiles')
        .select('username')
        .eq('id', post.user_id)
        .single();

      if (ownerError) throw ownerError;

      await addNotification(owner.username, req.session.username, post.id, 'like');
    }

    const { count, error: countError } = await supabase
      .from('likes')
      .select('*', {count:'exact', head:true})
      .eq('post_id', post.id);

    if (countError) throw countError;

    res.json({message:'تم تحديث الإعجاب', likes:count || 0});
  } catch (error) {
    console.error('Like error:', error.message);
    res.status(500).json({message:'تعذر تحديث الإعجاب'});
  }
});

app.post('/api/posts/:id/comments', async (req, res) => {
  try {
    if (!req.session.username) {
      return res.status(401).json({message:'سجل الدخول أولاً'});
    }

    const content = String(req.body.content || '').trim();
    const parentCommentId = req.body.parent_comment_id
      ? String(req.body.parent_comment_id).trim()
      : null;

    if (!content || content.length > 2000) {
      return res.status(400).json({message:'اكتب تعليقاً لا يتجاوز 2000 حرف'});
    }

    if (parentCommentId && !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(parentCommentId)) {
      return res.status(400).json({message:'معرّف التعليق غير صالح'});
    }

    const profile = await getProfile(req.session.username);

    const { data: post, error: postError } = await supabase
      .from('posts')
      .select('id,user_id')
      .eq('id', req.params.id)
      .single();

    if (postError || !post) {
      return res.status(404).json({message:'الموضوع غير موجود'});
    }

    if (parentCommentId) {
      const { data: parent, error: parentError } = await supabase
        .from('comments')
        .select('id,parent_comment_id')
        .eq('id', parentCommentId)
        .eq('post_id', post.id)
        .single();

      if (parentError || !parent) {
        return res.status(404).json({message:'التعليق الأصلي غير موجود'});
      }

      if (parent.parent_comment_id) {
        return res.status(400).json({message:'يمكن الرد على التعليق الأصلي فقط'});
      }
    }

    const { error } = await supabase.from('comments').insert({
      post_id: post.id,
      user_id: profile.id,
      content,
      parent_comment_id: parentCommentId
    });

    if (error) throw error;

    const { data: owner, error: ownerError } = await supabase
      .from('profiles')
      .select('username')
      .eq('id', post.user_id)
      .single();

    if (ownerError) throw ownerError;

    await addNotification(owner.username, req.session.username, post.id, 'comment');

    res.json({message: parentCommentId ? 'تم إرسال الرد بنجاح' : 'تم إضافة التعليق بنجاح'});
  } catch (error) {
    console.error('Comment error:', error.message);
    res.status(500).json({message:'تعذر إضافة التعليق'});
  }
});


app.delete('/api/posts/:id', async (req, res) => {
  try {
    if (!req.session.username) {
      return res.status(401).json({message:'سجل الدخول أولاً'});
    }

    const profile = await getProfile(req.session.username);

    const {data: post, error: postError} = await supabase
      .from('posts')
      .select('id,user_id,image_url,video_url')
      .eq('id', req.params.id)
      .single();

    if (postError || !post) {
      return res.status(404).json({message:'الموضوع غير موجود'});
    }

    if (post.user_id !== profile.id) {
      return res.status(403).json({message:'لا يمكنك حذف موضوع لا تملكه'});
    }

    const {error: commentsError} = await supabase
      .from('comments')
      .delete()
      .eq('post_id', post.id);

    if (commentsError) throw commentsError;

    const {error: likesError} = await supabase
      .from('likes')
      .delete()
      .eq('post_id', post.id);

    if (likesError) throw likesError;

    const {error: notificationsError} = await supabase
      .from('notifications')
      .delete()
      .eq('post_id', post.id);

    if (notificationsError) throw notificationsError;

    const {error: deleteError} = await supabase
      .from('posts')
      .delete()
      .eq('id', post.id)
      .eq('user_id', profile.id);

    if (deleteError) throw deleteError;

    if (post.image_url) {
      try {
        const imageUrl = new URL(post.image_url);
        const marker = '/storage/v1/object/public/forum-images/';
        const index = imageUrl.pathname.indexOf(marker);

        if (index !== -1) {
          const imagePath = decodeURIComponent(
            imageUrl.pathname.slice(index + marker.length)
          );

          if (imagePath) {
            const {error: imageError} = await supabase.storage
              .from('forum-images')
              .remove([imagePath]);

            if (imageError) {
              console.warn('Post image cleanup warning:', imageError.message);
            }
          }
        }
      } catch (imageError) {
        console.warn('Post image cleanup warning:', imageError.message);
      }
    }

    if (post.video_url) {
      try {
        const videoUrl = new URL(post.video_url);
        const marker = '/storage/v1/object/public/forum-videos/';
        const index = videoUrl.pathname.indexOf(marker);

        if (index !== -1) {
          const videoPath = decodeURIComponent(
            videoUrl.pathname.slice(index + marker.length)
          );

          if (videoPath) {
            const {error: videoError} = await supabase.storage
              .from('forum-videos')
              .remove([videoPath]);

            if (videoError) {
              console.warn('Post video cleanup warning:', videoError.message);
            }
          }
        }
      } catch (videoError) {
        console.warn('Post video cleanup warning:', videoError.message);
      }
    }

    res.json({message:'تم حذف الموضوع بنجاح'});
  } catch (error) {
    console.error('Delete post error:', error.message);
    res.status(500).json({message:'تعذر حذف الموضوع'});
  }
});

app.get('/api/notifications', async (req, res) => {
  try {
    if (!req.session.username) {
      return res.status(401).json({message:'سجل الدخول أولاً'});
    }

    const { data, error } = await supabase
      .from('notifications')
      .select('*')
      .eq('username', req.session.username)
      .order('created_at', {ascending:false});

    if (error) throw error;

    res.json(data.map(n => ({
      id: n.id,
      username: n.username,
      actor: n.actor,
      postId: n.post_id,
      type: n.type,
      read: n.is_read,
      date: n.created_at
    })));
  } catch (error) {
    console.error('Notifications error:', error.message);
    res.status(500).json({message:'تعذر تحميل الإشعارات'});
  }
});


app.patch('/api/notifications/read', async (req, res) => {
  try {
    if (!req.session.username) {
      return res.status(401).json({message:'سجل الدخول أولاً'});
    }

    const { error } = await supabase
      .from('notifications')
      .update({is_read: true})
      .eq('username', req.session.username)
      .eq('is_read', false);

    if (error) throw error;

    res.json({message:'تم تحديد الإشعارات كمقروءة'});
  } catch (error) {
    console.error('Mark notifications read error:', error.message);
    res.status(500).json({message:'تعذر تحديث الإشعارات'});
  }
});


// مكتبة فيديوهات الصقر المغوار

app.get('/api/video-library', async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('video_library')
      .select('id,title,description,youtube_url,youtube_id,created_at')
      .order('created_at', {ascending: false});

    if (error) throw error;
    res.json(data || []);
  } catch (error) {
    console.error('Video library error:', error.message);
    res.status(500).json({message: 'تعذر تحميل مكتبة الفيديوهات'});
  }
});

app.post('/api/video-library', async (req, res) => {
  try {
    if (!req.session.username) {
      return res.status(401).json({message: 'سجل الدخول أولاً'});
    }

    if (!isAdmin(req)) {
      return res.status(403).json({message: 'هذه العملية خاصة بمدير الموقع'});
    }

    const title = String(req.body.title || '').trim();
    const description = String(req.body.description || '').trim();
    const youtubeInput = String(req.body.youtube_url || '').trim();

    if (!title || !youtubeInput) {
      return res.status(400).json({message: 'اكتب عنوان الفيديو ورابط YouTube'});
    }

    if (title.length > 150 || description.length > 2000) {
      return res.status(400).json({message: 'العنوان أو الوصف أطول من الحد المسموح'});
    }

    const url = new URL(youtubeInput);
    const allowedHosts = [
      'youtube.com',
      'www.youtube.com',
      'm.youtube.com',
      'youtu.be'
    ];

    if (!['http:', 'https:'].includes(url.protocol) ||
        !allowedHosts.includes(url.hostname) ||
        url.port) {
      return res.status(400).json({message: 'رابط YouTube غير صالح'});
    }

    let youtubeId = '';

    if (url.hostname === 'youtu.be') {
      youtubeId = url.pathname.slice(1);
    } else if (url.pathname === '/watch') {
      youtubeId = url.searchParams.get('v') || '';
    } else {
      const match = url.pathname.match(
        /^\/(?:shorts|embed)\/([A-Za-z0-9_-]{11})\/?$/
      );
      if (match) youtubeId = match[1];
    }

    if (!/^[A-Za-z0-9_-]{11}$/.test(youtubeId)) {
      return res.status(400).json({message: 'معرّف فيديو YouTube غير صالح'});
    }

    const profile = await getProfile(req.session.username);

    const { data, error } = await supabase
      .from('video_library')
      .insert({
        title,
        description,
        youtube_url: 'https://www.youtube.com/watch?v=' + youtubeId,
        youtube_id: youtubeId,
        created_by: profile.id
      })
      .select('id,title,description,youtube_url,youtube_id,created_at')
      .single();

    if (error) throw error;

    res.json({message: 'تمت إضافة الفيديو إلى المكتبة', video: data});
  } catch (error) {
    console.error('Add library video error:', error.message);
    res.status(500).json({message: 'تعذرت إضافة الفيديو'});
  }
});

app.delete('/api/video-library/:id', async (req, res) => {
  try {
    if (!req.session.username) {
      return res.status(401).json({message: 'سجل الدخول أولاً'});
    }

    if (!isAdmin(req)) {
      return res.status(403).json({message: 'حذف الفيديوهات خاص بمدير الموقع'});
    }

    const id = String(req.params.id || '');

    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id)) {
      return res.status(400).json({message: 'معرّف الفيديو غير صالح'});
    }

    const { data, error } = await supabase
      .from('video_library')
      .delete()
      .eq('id', id)
      .select('id')
      .maybeSingle();

    if (error) throw error;

    if (!data) {
      return res.status(404).json({message: 'الفيديو غير موجود'});
    }

    res.json({message: 'تم حذف الفيديو من المكتبة'});
  } catch (error) {
    console.error('Delete library video error:', error.message);
    res.status(500).json({message: 'تعذر حذف الفيديو'});
  }
});

app.use((error, req, res, next) => {
  console.error('Server error:', error.message);
  if (res.headersSent) return next(error);

  if (error instanceof multer.MulterError) {
    if (error.code === 'LIMIT_FILE_SIZE') {
      return res.status(413).json({message:'حجم الملف أكبر من الحد المسموح'});
    }

    return res.status(400).json({message:'تعذر قبول الملف المرفق'});
  }

  if (
    error.message === 'يسمح بملفات الصور فقط' ||
    error.message === 'يسمح بصور JPG وPNG وGIF وWebP وفيديو MP4 وWebM فقط'
  ) {
    return res.status(400).json({message:error.message});
  }

  res.status(500).json({message:'حدث خطأ في الخادم'});
});

const PORT = process.env.PORT || 3000;

app.listen(PORT, '0.0.0.0', () => {
  console.log('منتدى الصقر المغوار يعمل على المنفذ ' + PORT);
});
