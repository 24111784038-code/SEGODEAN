import type { CollectionConfig } from 'payload'

export const Users: CollectionConfig = {
  slug: 'users',
  auth: {
    tokenExpiration: 28800, // 8 jam
  },
  admin: {
    useAsTitle: 'username',
    defaultColumns: ['username', 'name', 'email', 'role'],
  },
  access: {
    read: ({ req }) => Boolean(req.user),
    create: () => true,
    update: ({ req }) => Boolean(req.user),
    delete: ({ req }) => Boolean(req.user),
  },
  fields: [
    {
      name: 'name',
      type: 'text',
      required: true,
      label: 'Nama Lengkap',
    },
    {
      name: 'username',
      type: 'text',
      required: true,
      unique: true,
      index: true,
      label: 'Username',
    },
    {
      name: 'role',
      type: 'select',
      required: true,
      defaultValue: 'pengelola',
      options: [
        { label: 'Pengelola', value: 'pengelola' },
        { label: 'Kasir', value: 'kasir' },
      ],
      access: {
        create: () => false,
        update: ({ req }) => req.user?.collection === 'admins',
      },
    },
  ],
}
