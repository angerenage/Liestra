mount_inc = include_directories('include')

mount_lib = static_library('mount_access',
	sources : files('src/access.c'),
	c_args : userspace_c_args,
	include_directories : [userspace_inc, mount_inc],
	dependencies : [identity_manager_dep, vfs_dep],
	pic : false,
	install : false,
)

mount_dep = declare_dependency(
	include_directories : mount_inc,
	dependencies : [identity_manager_dep, vfs_dep],
	link_with : mount_lib,
)
